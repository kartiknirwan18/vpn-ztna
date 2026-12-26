package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	ztnav1 "github.com/vpn-ztna/vpn-ztna/gen/go/ztna/v1"
	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/coordinator"
	"github.com/vpn-ztna/vpn-ztna/internal/filter"
	"github.com/vpn-ztna/vpn-ztna/internal/identity"
	"github.com/vpn-ztna/vpn-ztna/internal/wg"
)

var (
	ErrRevoked          = errors.New("node: device certificate or session revoked")
	ErrMissingVerifyKey = errors.New("node: missing map verification key")
	ErrUnverifiedMap    = errors.New("node: unverified network map rejected")
)

// EnrolWithToken generates device keys, calls EnrolService.Enrol, and persists AgentState (0600).
func EnrolWithToken(ctx context.Context, client ztnav1.EnrolServiceClient, token, hostname, statePath string) (AgentState, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	idPub, idPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return AgentState{}, fmt.Errorf("node: generate identity key: %w", err)
	}
	wgPriv, wgPub, err := wg.GenerateKeyPair()
	if err != nil {
		return AgentState{}, fmt.Errorf("node: generate wg key: %w", err)
	}
	if hostname == "" {
		hostname, _ = os.Hostname()
	}

	payload := identity.BuildEnrolSignPayload(token, wgPub[:], hostname)
	sig := ed25519.Sign(idPriv, payload)

	resp, err := client.Enrol(ctx, &ztnav1.EnrolRequest{
		IdentityPubkey: idPub,
		WgPubkey:       wgPub[:],
		Auth:           &ztnav1.EnrolRequest_EnrolmentToken{EnrolmentToken: token},
		Hostname:       hostname,
		Os:             runtime.GOOS,
		Signature:      sig,
	})
	if err != nil {
		return AgentState{}, fmt.Errorf("node: enrol RPC: %w", err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(idPriv)
	if err != nil {
		return AgentState{}, fmt.Errorf("node: marshal identity key: %w", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})

	st := AgentState{
		NodeID:             resp.GetNodeId(),
		TenantID:           resp.GetTenantId(),
		Name:               resp.GetName(),
		DNSDomain:          resp.GetDnsDomain(),
		OverlayIPv4:        resp.GetOverlayIpv4(),
		OverlayIPv6:        resp.GetOverlayIpv6(),
		OverlayCIDRv4:      resp.GetOverlayCidrV4(),
		OverlayCIDRv6:      resp.GetOverlayCidrV6(),
		IdentityPrivKeyPEM: string(privPEM),
		WGPrivKeyB64:       base64.StdEncoding.EncodeToString(wgPriv[:]),
		DeviceCertPEM:      string(resp.GetDeviceCertificatePem()),
		CACertPEM:          string(resp.GetCaCertificatePem()),
		MapVerifyPubKeyB64: base64.StdEncoding.EncodeToString(resp.GetMapVerifyPubkey()),
	}
	if statePath != "" {
		if err := SaveState(statePath, st); err != nil {
			return AgentState{}, err
		}
	}
	return st, nil
}

// Agent manages the local WireGuard tunnel and verified NetworkMap synchronization.
type Agent struct {
	state           AgentState
	tunnel          wg.Tunnel
	pktFilter       filter.Filter
	clock           clock.Clock
	logger          *slog.Logger
	mapVerifyPubKey ed25519.PublicKey

	mu                 sync.Mutex
	lastAppliedVersion uint64
	currentMap         *ztnav1.NetworkMap
	endpoints          []string
	onUpdate           func(version uint64, isDiff bool)
}

// SetFilter attaches the stateful inbound packet filter enforced on every map/diff update.
func (a *Agent) SetFilter(f filter.Filter) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pktFilter = f
}

// NewAgent constructs an Agent wired to a Tunnel and AgentState.
func NewAgent(st AgentState, tunnel wg.Tunnel, clk clock.Clock, logger *slog.Logger) (*Agent, error) {
	if clk == nil {
		clk = clock.System()
	}
	if logger == nil {
		logger = slog.Default()
	}
	pub, err := st.MapVerifyPublicKey()
	if err != nil {
		return nil, err
	}
	return &Agent{
		state:           st,
		tunnel:          tunnel,
		clock:           clk,
		logger:          logger,
		mapVerifyPubKey: pub,
	}, nil
}

// SetEndpoints configures the local WireGuard endpoints reported in heartbeats.
func (a *Agent) SetEndpoints(eps []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.endpoints = append([]string(nil), eps...)
}

// OnMapApplied registers an optional test hook invoked after each map/diff application.
func (a *Agent) OnMapApplied(fn func(version uint64, isDiff bool)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.onUpdate = fn
}

// LastAppliedVersion returns the highest NetworkMap version applied so far.
func (a *Agent) LastAppliedVersion() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lastAppliedVersion
}

// CurrentMap returns a clone of the currently applied NetworkMap.
func (a *Agent) CurrentMap() *ztnav1.NetworkMap {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.currentMap == nil {
		return nil
	}
	return proto.Clone(a.currentMap).(*ztnav1.NetworkMap)
}

// ApplyNetworkMap verifies the signature and monotonic version, then applies peers to /internal/wg.
func (a *Agent) ApplyNetworkMap(ctx context.Context, m *ztnav1.NetworkMap) error {
	if m == nil {
		return errors.New("node: nil network map")
	}
	if len(a.mapVerifyPubKey) != ed25519.PublicKeySize {
		return ErrMissingVerifyKey
	}
	if err := coordinator.VerifyNetworkMap(m, a.mapVerifyPubKey); err != nil {
		return fmt.Errorf("%w: %w", ErrUnverifiedMap, err)
	}

	a.mu.Lock()
	if m.GetVersion() <= a.lastAppliedVersion {
		a.mu.Unlock()
		return coordinator.ErrStaleMapVersion
	}
	peers, err := toWGPeers(m.GetPeers())
	if err != nil {
		a.mu.Unlock()
		return err
	}
	if a.pktFilter != nil {
		rules, rerr := toFilterRules(m.GetPacketFilter())
		if rerr != nil {
			_ = a.pktFilter.ApplyRules(ctx, nil)
			a.mu.Unlock()
			return rerr
		}
		if err := a.pktFilter.ApplyRules(ctx, rules); err != nil {
			a.mu.Unlock()
			return fmt.Errorf("node: apply packet filter: %w", err)
		}
	}
	if err := a.tunnel.SetPeers(ctx, peers); err != nil {
		a.mu.Unlock()
		return fmt.Errorf("node: apply tunnel peers: %w", err)
	}
	a.lastAppliedVersion = m.GetVersion()
	a.currentMap = proto.Clone(m).(*ztnav1.NetworkMap)
	cb := a.onUpdate
	a.mu.Unlock()

	if cb != nil {
		cb(m.GetVersion(), false)
	}
	return nil
}

// ApplyNetworkMapDiff verifies signature, monotonicity, and base version, then applies peer diff.
func (a *Agent) ApplyNetworkMapDiff(ctx context.Context, d *ztnav1.NetworkMapDiff) error {
	if d == nil {
		return errors.New("node: nil network map diff")
	}
	if len(a.mapVerifyPubKey) != ed25519.PublicKeySize {
		return ErrMissingVerifyKey
	}
	if err := coordinator.VerifyNetworkMapDiff(d, a.mapVerifyPubKey); err != nil {
		return fmt.Errorf("%w: %w", ErrUnverifiedMap, err)
	}

	a.mu.Lock()
	if d.GetNewVersion() <= a.lastAppliedVersion {
		a.mu.Unlock()
		return coordinator.ErrStaleMapVersion
	}
	if a.currentMap == nil || d.GetBaseVersion() != a.lastAppliedVersion {
		a.mu.Unlock()
		return coordinator.ErrBaseVersionMismatch
	}

	next := proto.Clone(a.currentMap).(*ztnav1.NetworkMap)
	next.Version = d.GetNewVersion()
	if d.GetSelf() != nil {
		next.Self = proto.Clone(d.GetSelf()).(*ztnav1.SelfNode)
	}
	if d.GetDns() != nil {
		next.Dns = proto.Clone(d.GetDns()).(*ztnav1.DnsConfig)
	}
	if d.GetReplacePacketFilter() {
		next.PacketFilter = make([]*ztnav1.PacketFilterRule, 0, len(d.GetPacketFilter()))
		for _, r := range d.GetPacketFilter() {
			next.PacketFilter = append(next.PacketFilter, proto.Clone(r).(*ztnav1.PacketFilterRule))
		}
	}

	removed := make(map[string]struct{}, len(d.GetRemovedPeerIds()))
	for _, id := range d.GetRemovedPeerIds() {
		removed[id] = struct{}{}
	}
	upserted := make(map[string]*ztnav1.Peer, len(d.GetUpsertedPeers()))
	for _, p := range d.GetUpsertedPeers() {
		upserted[p.GetNodeId()] = proto.Clone(p).(*ztnav1.Peer)
	}

	merged := make([]*ztnav1.Peer, 0, len(next.GetPeers())+len(upserted))
	for _, p := range next.GetPeers() {
		if _, isRemoved := removed[p.GetNodeId()]; isRemoved {
			continue
		}
		if up, isUpdated := upserted[p.GetNodeId()]; isUpdated {
			merged = append(merged, up)
			delete(upserted, p.GetNodeId())
			continue
		}
		merged = append(merged, p)
	}
	for _, p := range upserted {
		merged = append(merged, p)
	}
	next.Peers = merged

	wgPeers, err := toWGPeers(next.GetPeers())
	if err != nil {
		a.mu.Unlock()
		return err
	}
	if a.pktFilter != nil && d.GetReplacePacketFilter() {
		rules, rerr := toFilterRules(next.GetPacketFilter())
		if rerr != nil {
			_ = a.pktFilter.ApplyRules(ctx, nil)
			a.mu.Unlock()
			return rerr
		}
		if err := a.pktFilter.ApplyRules(ctx, rules); err != nil {
			a.mu.Unlock()
			return fmt.Errorf("node: apply packet filter diff: %w", err)
		}
	}
	if err := a.tunnel.SetPeers(ctx, wgPeers); err != nil {
		a.mu.Unlock()
		return fmt.Errorf("node: apply tunnel diff: %w", err)
	}

	a.lastAppliedVersion = d.GetNewVersion()
	a.currentMap = next
	cb := a.onUpdate
	a.mu.Unlock()

	if cb != nil {
		cb(d.GetNewVersion(), true)
	}
	return nil
}

// RunSync runs the Sync bidirectional stream until ctx is cancelled or the server revokes/disconnects.
func (a *Agent) RunSync(ctx context.Context, client ztnav1.CoordinatorServiceClient) error {
	stream, err := client.Sync(ctx)
	if err != nil {
		return fmt.Errorf("node: open sync stream: %w", err)
	}

	a.mu.Lock()
	lastVer := a.lastAppliedVersion
	a.mu.Unlock()

	if err := stream.Send(&ztnav1.SyncRequest{
		Message: &ztnav1.SyncRequest_Hello{
			Hello: &ztnav1.ClientHello{
				Capabilities:       []string{"netmap-diff-v1", "heartbeat-v1"},
				LastAppliedVersion: lastVer,
			},
		},
	}); err != nil {
		return fmt.Errorf("node: send ClientHello: %w", err)
	}

	// Receive initial ServerHello.
	first, err := stream.Recv()
	if err != nil {
		return fmt.Errorf("node: recv ServerHello: %w", err)
	}
	hbInterval := 25 * time.Second
	if sh := first.GetHello(); sh != nil && sh.GetHeartbeatIntervalSeconds() > 0 {
		hbInterval = time.Duration(sh.GetHeartbeatIntervalSeconds()) * time.Second
	}

	hbCtx, hbCancel := context.WithCancel(ctx)
	defer hbCancel()
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		ticker := a.clock.NewTicker(hbInterval)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C():
				a.mu.Lock()
				eps := append([]string(nil), a.endpoints...)
				a.mu.Unlock()
				if err := stream.Send(&ztnav1.SyncRequest{
					Message: &ztnav1.SyncRequest_Heartbeat{
						Heartbeat: &ztnav1.Heartbeat{
							Endpoints:  eps,
							SentAtUnix: a.clock.Now().Unix(),
						},
					},
				}); err != nil {
					return
				}
			}
		}
	}()

	for {
		resp, err := stream.Recv()
		if err != nil {
			hbCancel()
			<-hbDone
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("node: sync recv: %w", err)
		}
		switch m := resp.GetMessage().(type) {
		case *ztnav1.SyncResponse_FullMap:
			if err := a.ApplyNetworkMap(ctx, m.FullMap); err != nil {
				a.logger.WarnContext(ctx, "rejected full network map", slog.String("error", err.Error()))
				continue
			}
			_ = stream.Send(&ztnav1.SyncRequest{Message: &ztnav1.SyncRequest_Ack{Ack: &ztnav1.MapAck{Version: m.FullMap.GetVersion()}}})
		case *ztnav1.SyncResponse_Diff:
			if err := a.ApplyNetworkMapDiff(ctx, m.Diff); err != nil {
				a.logger.WarnContext(ctx, "rejected network map diff", slog.String("error", err.Error()))
				if errors.Is(err, coordinator.ErrBaseVersionMismatch) {
					hbCancel()
					<-hbDone
					return err
				}
				continue
			}
			_ = stream.Send(&ztnav1.SyncRequest{Message: &ztnav1.SyncRequest_Ack{Ack: &ztnav1.MapAck{Version: m.Diff.GetNewVersion()}}})
		case *ztnav1.SyncResponse_Revocation:
			hbCancel()
			<-hbDone
			if a.pktFilter != nil {
				_ = a.pktFilter.ApplyRules(ctx, nil)
			}
			_ = a.tunnel.SetPeers(ctx, nil)
			return ErrRevoked
		}
	}
}

func toFilterRules(pbRules []*ztnav1.PacketFilterRule) ([]filter.Rule, error) {
	out := make([]filter.Rule, 0, len(pbRules))
	for _, r := range pbRules {
		srcs := make([]netip.Prefix, 0, len(r.GetSrcIps()))
		for _, s := range r.GetSrcIps() {
			pfx, err := parseIPOrPrefix(s)
			if err != nil {
				return nil, err
			}
			srcs = append(srcs, pfx)
		}
		dsts := make([]netip.Prefix, 0, len(r.GetDstIps()))
		for _, d := range r.GetDstIps() {
			pfx, err := parseIPOrPrefix(d)
			if err != nil {
				return nil, err
			}
			dsts = append(dsts, pfx)
		}
		ports := make([]uint16, 0, len(r.GetDstPorts()))
		for _, p := range r.GetDstPorts() {
			if p == 0 || p > 65535 {
				return nil, filter.ErrInvalidRuleSet
			}
			ports = append(ports, uint16(p))
		}
		out = append(out, filter.Rule{
			SrcPrefixes: srcs,
			DstPrefixes: dsts,
			DstPorts:    ports,
			Protocol:    r.GetProtocol(),
		})
	}
	return out, nil
}

func parseIPOrPrefix(s string) (netip.Prefix, error) {
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return pfx, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("node: invalid ip/prefix %q: %w", s, err)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func toWGPeers(peers []*ztnav1.Peer) ([]wg.PeerConfig, error) {
	out := make([]wg.PeerConfig, 0, len(peers))
	for _, p := range peers {
		if len(p.GetWgPubkey()) != wg.KeyLen {
			return nil, wg.ErrInvalidPeerKey
		}
		var key wg.Key
		copy(key[:], p.GetWgPubkey())
		allowed := make([]netip.Prefix, 0, len(p.GetAllowedIps()))
		for _, raw := range p.GetAllowedIps() {
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("node: parse allowed ip %q: %w", raw, err)
			}
			allowed = append(allowed, pfx)
		}
		ep := ""
		if len(p.GetEndpoints()) > 0 {
			ep = p.GetEndpoints()[0]
		}
		out = append(out, wg.PeerConfig{
			PublicKey:           key,
			Endpoint:            ep,
			AllowedIPs:          allowed,
			PersistentKeepalive: time.Duration(p.GetKeepaliveSeconds()) * time.Second,
		})
	}
	return out, nil
}
