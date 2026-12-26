package coordinator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	ztnav1 "github.com/vpn-ztna/vpn-ztna/gen/go/ztna/v1"
	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/identity"
	"github.com/vpn-ztna/vpn-ztna/internal/policy"
	"github.com/vpn-ztna/vpn-ztna/internal/store"
)

const (
	DefaultHeartbeatInterval = 25 * time.Second
	DefaultMissedHeartbeats  = 3
	DefaultSendQueueSize     = 16
	maxCachedVersionsPerNode = 16
)

var (
	ErrUnauthenticated = errors.New("coordinator: unauthenticated device")
	ErrSlowClient      = errors.New("coordinator: slow stream client disconnected")
)

// PolicyArtifactProvider optionally supplies policy-compiled peers and packet filter rules
// for a tenant/node. When nil, P1.5 mesh-all mode is used.
type PolicyArtifactProvider interface {
	CompiledForNode(ctx context.Context, tenantID, nodeID uuid.UUID) (policy.CompiledNodeArtifact, bool, error)
}

// Config configures the Coordinator service.
type Config struct {
	HeartbeatInterval     time.Duration
	MissedHeartbeatsLimit int
	SendQueueSize         int
	SigningPrivateKey     ed25519.PrivateKey
	PolicyProvider        PolicyArtifactProvider
}

type activeStream struct {
	tenantID uuid.UUID
	nodeID   uuid.UUID
	sendCh   chan *ztnav1.SyncResponse
	wakeCh   chan struct{}
	cancel   context.CancelFunc
}

// Service implements CoordinatorService (Sync bidirectional stream and RotateKey).
type Service struct {
	ztnav1.UnimplementedCoordinatorServiceServer

	store  store.Store
	clock  clock.Clock
	logger *slog.Logger
	cfg    Config

	mu      sync.Mutex
	streams map[uuid.UUID]map[uuid.UUID]*activeStream   // tenantID -> nodeID -> stream
	history map[uuid.UUID]map[uint64]*ztnav1.NetworkMap // nodeID -> version -> map
	histSeq map[uuid.UUID][]uint64                      // nodeID -> bounded FIFO versions
}

// NewService creates a Coordinator Service.
func NewService(st store.Store, clk clock.Clock, logger *slog.Logger, cfg Config) *Service {
	if clk == nil {
		clk = clock.System()
	}
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if cfg.MissedHeartbeatsLimit <= 0 {
		cfg.MissedHeartbeatsLimit = DefaultMissedHeartbeats
	}
	if cfg.SendQueueSize <= 0 {
		cfg.SendQueueSize = DefaultSendQueueSize
	}
	return &Service{
		store:   st,
		clock:   clk,
		logger:  logger,
		cfg:     cfg,
		streams: make(map[uuid.UUID]map[uuid.UUID]*activeStream),
		history: make(map[uuid.UUID]map[uint64]*ztnav1.NetworkMap),
		histSeq: make(map[uuid.UUID][]uint64),
	}
}

// ServerTLSConfig returns a TLS 1.3 server configuration that requests a client
// certificate when available. Unauthenticated Enrol RPCs rely on enrolment tokens,
// while Sync and RotateKey fail closed unless authenticatePeer verifies a tenant-CA
// signed device certificate.
func ServerTLSConfig(serverCert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequestClientCert,
	}
}

// NotifyTenant wakes all active streams for tenantID so they compute and push diffs.
func (s *Service) NotifyTenant(tenantID uuid.UUID, _ int64) {
	s.mu.Lock()
	peersMap := s.streams[tenantID]
	targets := make([]*activeStream, 0, len(peersMap))
	for _, st := range peersMap {
		targets = append(targets, st)
	}
	s.mu.Unlock()

	for _, st := range targets {
		select {
		case st.wakeCh <- struct{}{}:
		default:
		}
	}
}

// ListenPGNotifications subscribes to PostgreSQL LISTEN ztna_map_changes and wakes matching tenant streams.
func (s *Service) ListenPGNotifications(ctx context.Context, connString string) error {
	conn, err := pgx.Connect(ctx, connString)
	if err != nil {
		return fmt.Errorf("coordinator: connect pg listen: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()

	if _, err := conn.Exec(ctx, "LISTEN ztna_map_changes"); err != nil {
		return fmt.Errorf("coordinator: LISTEN ztna_map_changes: %w", err)
	}

	for {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("coordinator: wait notification: %w", err)
		}
		tidStr, verStr, ok := strings.Cut(n.Payload, ":")
		if !ok {
			continue
		}
		tid, err := uuid.Parse(tidStr)
		if err != nil {
			continue
		}
		ver, _ := strconv.ParseInt(verStr, 10, 64)
		s.NotifyTenant(tid, ver)
	}
}

// SweepOfflineNodes marks nodes that missed MissedHeartbeatsLimit heartbeats as offline.
func (s *Service) SweepOfflineNodes(ctx context.Context, tenantID uuid.UUID) (int, error) {
	cutoff := s.clock.Now().Add(-time.Duration(s.cfg.MissedHeartbeatsLimit) * s.cfg.HeartbeatInterval)
	marked := 0
	var newVer int64

	err := s.store.WithTenant(ctx, tenantID, func(ctx context.Context, tx store.TenantStore) error {
		nodes, err := tx.ListAllActiveNodes(ctx)
		if err != nil {
			return err
		}
		for _, n := range nodes {
			if n.Status == "online" && !n.LastSeen.After(cutoff) {
				if _, err := tx.MarkNodeOffline(ctx, n.ID); err != nil {
					return err
				}
				marked++
			}
		}
		if marked > 0 {
			newVer, err = tx.IncrementMapVersion(ctx)
			if err != nil {
				return err
			}
			if err := tx.NotifyMapChange(ctx, newVer); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("coordinator: sweep offline nodes: %w", err)
	}
	if marked > 0 {
		s.NotifyTenant(tenantID, newVer)
	}
	return marked, nil
}

// RotateKey updates a node's WireGuard public key after verifying its Ed25519 signature.
func (s *Service) RotateKey(ctx context.Context, req *ztnav1.RotateKeyRequest) (*ztnav1.RotateKeyResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	tenantID, nodeID, err := s.authenticatePeer(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "device authentication failed")
	}
	if req == nil || len(req.GetNewWgPubkey()) != 32 {
		return nil, status.Error(codes.InvalidArgument, "invalid wireguard key")
	}
	if req.GetNodeId() != "" && req.GetNodeId() != nodeID.String() {
		return nil, status.Error(codes.PermissionDenied, "node mismatch")
	}

	var newVer int64
	err = s.store.WithTenant(ctx, tenantID, func(ctx context.Context, tx store.TenantStore) error {
		node, err := tx.GetNode(ctx, nodeID)
		if err != nil {
			return err
		}
		payload := append([]byte("ztna-rotate-wg-v1\x00"), req.GetNewWgPubkey()...)
		if len(node.IdentityPubKey) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(node.IdentityPubKey), payload, req.GetSignature()) {
			return ErrUnauthenticated
		}
		if _, err := tx.UpdateNodeWGKey(ctx, nodeID, req.GetNewWgPubkey()); err != nil {
			return err
		}
		newVer, err = tx.IncrementMapVersion(ctx)
		if err != nil {
			return err
		}
		if err := tx.NotifyMapChange(ctx, newVer); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			return nil, status.Error(codes.Unauthenticated, "invalid key rotation signature")
		}
		return nil, status.Error(codes.Internal, "rotate key failed")
	}
	s.NotifyTenant(tenantID, newVer)
	return &ztnav1.RotateKeyResponse{Accepted: true, NewMapVersion: uint64(max(newVer, 0))}, nil // #nosec G115 -- map version clamped >= 0
}

// Sync handles the long-lived bidirectional agent control stream.
func (s *Service) Sync(stream ztnav1.CoordinatorService_SyncServer) error {
	baseCtx := stream.Context()
	tenantID, nodeID, err := s.authenticatePeer(baseCtx)
	if err != nil {
		return status.Error(codes.Unauthenticated, "device certificate authentication failed")
	}

	firstMsg, err := stream.Recv()
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "missing initial ClientHello: %v", err)
	}
	hello := firstMsg.GetHello()
	if hello == nil {
		return status.Error(codes.InvalidArgument, "first message must be ClientHello")
	}

	streamCtx, cancel := context.WithCancel(baseCtx)
	defer cancel()

	st := &activeStream{
		tenantID: tenantID,
		nodeID:   nodeID,
		sendCh:   make(chan *ztnav1.SyncResponse, s.cfg.SendQueueSize),
		wakeCh:   make(chan struct{}, 1),
		cancel:   cancel,
	}
	s.registerStream(st)
	defer s.unregisterStream(st)

	// Send ServerHello with negotiated capabilities.
	if !s.enqueue(st, &ztnav1.SyncResponse{
		Message: &ztnav1.SyncResponse_Hello{
			Hello: &ztnav1.ServerHello{
				Capabilities:             []string{"netmap-diff-v1", "heartbeat-v1", "endpoints-v1"},
				HeartbeatIntervalSeconds: int64(s.cfg.HeartbeatInterval / time.Second),
			},
		},
	}) {
		return status.Error(codes.ResourceExhausted, ErrSlowClient.Error())
	}

	currentMap, err := s.buildNetworkMap(streamCtx, tenantID, nodeID)
	if err != nil {
		return status.Error(codes.Internal, "failed to build network map")
	}
	s.recordSnapshot(nodeID, currentMap)

	var lastSent *ztnav1.NetworkMap
	if prev := s.lookupSnapshot(nodeID, hello.GetLastAppliedVersion()); prev != nil && hello.GetLastAppliedVersion() > 0 {
		if currentMap.Version > prev.Version {
			diff, err := s.buildDiff(prev, currentMap)
			if err != nil {
				return status.Error(codes.Internal, "failed to build diff")
			}
			if !s.enqueue(st, &ztnav1.SyncResponse{Message: &ztnav1.SyncResponse_Diff{Diff: diff}}) {
				return status.Error(codes.ResourceExhausted, ErrSlowClient.Error())
			}
		}
		lastSent = currentMap
	} else {
		if !s.enqueue(st, &ztnav1.SyncResponse{Message: &ztnav1.SyncResponse_FullMap{FullMap: currentMap}}) {
			return status.Error(codes.ResourceExhausted, ErrSlowClient.Error())
		}
		lastSent = currentMap
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 3)

	// Writer goroutine (bounded queue -> stream.Send).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-streamCtx.Done():
				return
			case msg := <-st.sendCh:
				if err := stream.Send(msg); err != nil {
					cancel()
					select {
					case errCh <- err:
					default:
					}
					return
				}
			}
		}
	}()

	// Map pusher goroutine (woken by NotifyTenant).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-streamCtx.Done():
				return
			case <-st.wakeCh:
				nextMap, err := s.buildNetworkMap(streamCtx, tenantID, nodeID)
				if err != nil {
					if errors.Is(err, context.Canceled) {
						return
					}
					if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrPermissionDenied) {
						_ = s.enqueue(st, &ztnav1.SyncResponse{
							Message: &ztnav1.SyncResponse_Revocation{
								Revocation: &ztnav1.RevocationNotice{Reason: "node revoked or isolated"},
							},
						})
						cancel()
						return
					}
					s.logger.WarnContext(streamCtx, "rebuild map failed",
						slog.String("tenant_id", tenantID.String()),
						slog.String("device_id", nodeID.String()),
						slog.String("error", err.Error()),
					)
					continue
				}
				if nextMap.Version <= lastSent.Version {
					continue
				}
				s.recordSnapshot(nodeID, nextMap)
				diff, err := s.buildDiff(lastSent, nextMap)
				if err != nil {
					continue
				}
				if !s.enqueue(st, &ztnav1.SyncResponse{Message: &ztnav1.SyncResponse_Diff{Diff: diff}}) {
					s.logger.WarnContext(streamCtx, "disconnecting slow stream client",
						slog.String("tenant_id", tenantID.String()),
						slog.String("device_id", nodeID.String()),
					)
					select {
					case errCh <- status.Error(codes.ResourceExhausted, ErrSlowClient.Error()):
					default:
					}
					cancel()
					return
				}
				lastSent = nextMap
			}
		}
	}()

	// Reader goroutine: unblocks when Sync returns and gRPC closes the stream.
	go func() {
		for {
			req, err := stream.Recv()
			if err != nil {
				if !errors.Is(err, io.EOF) && streamCtx.Err() == nil {
					select {
					case errCh <- err:
					default:
					}
				}
				cancel()
				return
			}
			if err := s.handleClientMessage(streamCtx, tenantID, nodeID, req); err != nil {
				select {
				case errCh <- err:
				default:
				}
				cancel()
				return
			}
		}
	}()

	<-streamCtx.Done()
	wg.Wait()
	close(errCh)
	for e := range errCh {
		if e != nil && !errors.Is(e, context.Canceled) {
			return e
		}
	}
	return nil
}

func (s *Service) handleClientMessage(ctx context.Context, tenantID, nodeID uuid.UUID, req *ztnav1.SyncRequest) error {
	switch m := req.GetMessage().(type) {
	case *ztnav1.SyncRequest_Heartbeat:
		now := s.clock.Now()
		eps := m.Heartbeat.GetEndpoints()
		var changed bool
		var newVer int64
		err := s.store.WithTenant(ctx, tenantID, func(ctx context.Context, tx store.TenantStore) error {
			prev, err := tx.GetNode(ctx, nodeID)
			if err != nil {
				return err
			}
			wasOffline := prev.Status != "online"
			endpointsChanged := !slices.Equal(prev.Endpoints, eps)
			if _, err := tx.UpdateNodeHeartbeat(ctx, nodeID, eps, now); err != nil {
				return err
			}
			if wasOffline || endpointsChanged {
				changed = true
				newVer, err = tx.IncrementMapVersion(ctx)
				if err != nil {
					return err
				}
				if err := tx.NotifyMapChange(ctx, newVer); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return status.Error(codes.PermissionDenied, "heartbeat rejected")
		}
		if changed {
			s.NotifyTenant(tenantID, newVer)
		}
	case *ztnav1.SyncRequest_Endpoints:
		targetID, err := uuid.Parse(m.Endpoints.GetPeerNodeId())
		if err != nil {
			return nil
		}
		s.mu.Lock()
		target := s.streams[tenantID][targetID]
		s.mu.Unlock()
		if target != nil {
			_ = s.enqueue(target, &ztnav1.SyncResponse{
				Message: &ztnav1.SyncResponse_Endpoints{
					Endpoints: &ztnav1.ExchangeEndpoints{
						PeerNodeId: nodeID.String(),
						Candidates: slices.Clone(m.Endpoints.GetCandidates()),
					},
				},
			})
		}
	case *ztnav1.SyncRequest_Ack:
		// Map ack metric point.
	}
	return nil
}

func (s *Service) authenticatePeer(ctx context.Context) (uuid.UUID, uuid.UUID, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return uuid.Nil, uuid.Nil, ErrUnauthenticated
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.PeerCertificates) == 0 {
		return uuid.Nil, uuid.Nil, ErrUnauthenticated
	}
	cert := tlsInfo.State.PeerCertificates[0]
	tenantID, nodeID, err := identity.ParseDeviceIdentity(cert)
	if err != nil {
		return uuid.Nil, uuid.Nil, ErrUnauthenticated
	}

	err = s.store.WithTenant(ctx, tenantID, func(ctx context.Context, tx store.TenantStore) error {
		tenant, err := tx.GetTenant(ctx)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		block, _ := pem.Decode(tenant.CACertPEM)
		if block == nil {
			return ErrUnauthenticated
		}
		caCert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return ErrUnauthenticated
		}
		pool.AddCert(caCert)
		if _, err := cert.Verify(x509.VerifyOptions{
			Roots:       pool,
			CurrentTime: s.clock.Now(),
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			return ErrUnauthenticated
		}

		node, err := tx.GetNode(ctx, nodeID)
		if err != nil {
			return err
		}
		if node.Status == "revoked" || node.Status == "isolated" {
			return store.ErrPermissionDenied
		}
		return nil
	})
	if err != nil {
		return uuid.Nil, uuid.Nil, ErrUnauthenticated
	}
	return tenantID, nodeID, nil
}

func (s *Service) buildNetworkMap(ctx context.Context, tenantID, selfID uuid.UUID) (*ztnav1.NetworkMap, error) {
	var out *ztnav1.NetworkMap
	err := s.store.WithTenant(ctx, tenantID, func(ctx context.Context, tx store.TenantStore) error {
		tenant, err := tx.GetTenant(ctx)
		if err != nil {
			return err
		}
		nodes, err := tx.ListAllActiveNodes(ctx)
		if err != nil {
			return err
		}
		tagMap, err := tx.ListNodeTagNames(ctx)
		if err != nil {
			return err
		}

		var selfNode *store.Node
		peers := make([]*ztnav1.Peer, 0, len(nodes))
		records := make([]*ztnav1.DnsRecord, 0, len(nodes))

		sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID.String() < nodes[j].ID.String() })
		for i := range nodes {
			n := &nodes[i]
			records = append(records, &ztnav1.DnsRecord{
				Name: n.Name,
				Ip:   n.OverlayIP.String(),
				Ipv6: n.OverlayIPv6.String(),
			})
			if n.ID == selfID {
				selfNode = n
				continue
			}
			peers = append(peers, &ztnav1.Peer{
				NodeId:           n.ID.String(),
				Name:             n.Name,
				WgPubkey:         bytes.Clone(n.WGPubKey),
				Endpoints:        slices.Clone(n.Endpoints),
				AllowedIps:       []string{netip.PrefixFrom(n.OverlayIP, 32).String(), netip.PrefixFrom(n.OverlayIPv6, 128).String()},
				KeepaliveSeconds: 25,
				OverlayIp:        n.OverlayIP.String(),
				OverlayIpv6:      n.OverlayIPv6.String(),
			})
		}
		if selfNode == nil {
			return store.ErrNotFound
		}
		if selfNode.Status == "isolated" || selfNode.Status == "revoked" {
			return store.ErrPermissionDenied
		}

		m := &ztnav1.NetworkMap{
			Version: uint64(max(tenant.MapVersion, 0)), // #nosec G115 -- map version clamped >= 0
			Self: &ztnav1.SelfNode{
				NodeId:      selfNode.ID.String(),
				Name:        selfNode.Name,
				OverlayIp:   selfNode.OverlayIP.String(),
				OverlayIpv6: selfNode.OverlayIPv6.String(),
				Tags:        slices.Clone(tagMap[selfNode.ID]),
			},
			Peers: peers,
			Dns: &ztnav1.DnsConfig{
				TenantDomain: tenant.DNSDomain,
				Records:      records,
			},
		}
		out = m
		return nil
	})
	if err != nil {
		return nil, err
	}
	m := out
	if s.cfg.PolicyProvider != nil {
		art, ok, err := s.cfg.PolicyProvider.CompiledForNode(ctx, tenantID, selfID)
		if err != nil {
			return nil, err
		}
		if ok {
			compiledPeers := make([]*ztnav1.Peer, 0, len(art.Peers))
			for _, cp := range art.Peers {
				allowed := make([]string, 0, len(cp.AllowedIPs))
				for _, pfx := range cp.AllowedIPs {
					allowed = append(allowed, pfx.String())
				}
				compiledPeers = append(compiledPeers, &ztnav1.Peer{
					NodeId:           cp.NodeID.String(),
					Name:             cp.Name,
					WgPubkey:         bytes.Clone(cp.WGPubKey),
					Endpoints:        slices.Clone(cp.Endpoints),
					AllowedIps:       allowed,
					Roles:            slices.Clone(cp.Roles),
					KeepaliveSeconds: 25,
					OverlayIp:        cp.OverlayIP.String(),
					OverlayIpv6:      cp.OverlayIPv6.String(),
				})
			}
			m.Peers = compiledPeers
			pbRules := make([]*ztnav1.PacketFilterRule, 0, len(art.PacketFilter))
			for _, r := range art.PacketFilter {
				srcs := make([]string, 0, len(r.SrcPrefixes))
				for _, p := range r.SrcPrefixes {
					srcs = append(srcs, p.String())
				}
				dsts := make([]string, 0, len(r.DstPrefixes))
				for _, p := range r.DstPrefixes {
					dsts = append(dsts, p.String())
				}
				ports := make([]uint32, 0, len(r.DstPorts))
				for _, pt := range r.DstPorts {
					ports = append(ports, uint32(pt))
				}
				pbRules = append(pbRules, &ztnav1.PacketFilterRule{
					SrcIps:   srcs,
					DstIps:   dsts,
					DstPorts: ports,
					Protocol: r.Protocol,
				})
			}
			m.PacketFilter = pbRules
		}
	}
	if len(s.cfg.SigningPrivateKey) == ed25519.PrivateKeySize {
		if err := SignNetworkMap(m, s.cfg.SigningPrivateKey); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func (s *Service) buildDiff(prev, next *ztnav1.NetworkMap) (*ztnav1.NetworkMapDiff, error) {
	prevPeers := make(map[string]*ztnav1.Peer, len(prev.GetPeers()))
	for _, p := range prev.GetPeers() {
		prevPeers[p.GetNodeId()] = p
	}
	nextPeers := make(map[string]*ztnav1.Peer, len(next.GetPeers()))
	for _, p := range next.GetPeers() {
		nextPeers[p.GetNodeId()] = p
	}

	var upserted []*ztnav1.Peer
	for _, p := range next.GetPeers() {
		old, exists := prevPeers[p.GetNodeId()]
		if !exists || !proto.Equal(old, p) {
			upserted = append(upserted, proto.Clone(p).(*ztnav1.Peer))
		}
	}
	var removed []string
	for id := range prevPeers {
		if _, exists := nextPeers[id]; !exists {
			removed = append(removed, id)
		}
	}
	sort.Strings(removed)

	diff := &ztnav1.NetworkMapDiff{
		BaseVersion:    prev.GetVersion(),
		NewVersion:     next.GetVersion(),
		UpsertedPeers:  upserted,
		RemovedPeerIds: removed,
	}
	if !proto.Equal(prev.GetSelf(), next.GetSelf()) {
		diff.Self = proto.Clone(next.GetSelf()).(*ztnav1.SelfNode)
	}
	if !proto.Equal(prev.GetDns(), next.GetDns()) {
		diff.Dns = proto.Clone(next.GetDns()).(*ztnav1.DnsConfig)
	}
	if !slices.EqualFunc(prev.GetPacketFilter(), next.GetPacketFilter(), func(a, b *ztnav1.PacketFilterRule) bool {
		return proto.Equal(a, b)
	}) {
		diff.ReplacePacketFilter = true
		for _, r := range next.GetPacketFilter() {
			diff.PacketFilter = append(diff.PacketFilter, proto.Clone(r).(*ztnav1.PacketFilterRule))
		}
	}
	if len(s.cfg.SigningPrivateKey) == ed25519.PrivateKeySize {
		if err := SignNetworkMapDiff(diff, s.cfg.SigningPrivateKey); err != nil {
			return nil, err
		}
	}
	return diff, nil
}

func (s *Service) enqueue(st *activeStream, msg *ztnav1.SyncResponse) bool {
	select {
	case st.sendCh <- msg:
		return true
	default:
		st.cancel()
		return false
	}
}

func (s *Service) registerStream(st *activeStream) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streams[st.tenantID] == nil {
		s.streams[st.tenantID] = make(map[uuid.UUID]*activeStream)
	}
	if old, exists := s.streams[st.tenantID][st.nodeID]; exists {
		old.cancel()
	}
	s.streams[st.tenantID][st.nodeID] = st
}

func (s *Service) unregisterStream(st *activeStream) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.streams[st.tenantID][st.nodeID]; ok && cur == st {
		delete(s.streams[st.tenantID], st.nodeID)
	}
}

func (s *Service) recordSnapshot(nodeID uuid.UUID, m *ztnav1.NetworkMap) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.history[nodeID] == nil {
		s.history[nodeID] = make(map[uint64]*ztnav1.NetworkMap)
	}
	if _, exists := s.history[nodeID][m.Version]; !exists {
		s.histSeq[nodeID] = append(s.histSeq[nodeID], m.Version)
	}
	s.history[nodeID][m.Version] = proto.Clone(m).(*ztnav1.NetworkMap)
	for len(s.histSeq[nodeID]) > maxCachedVersionsPerNode {
		evict := s.histSeq[nodeID][0]
		s.histSeq[nodeID] = s.histSeq[nodeID][1:]
		delete(s.history[nodeID], evict)
	}
}

func (s *Service) lookupSnapshot(nodeID uuid.UUID, version uint64) *ztnav1.NetworkMap {
	if version == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if m, ok := s.history[nodeID][version]; ok {
		return proto.Clone(m).(*ztnav1.NetworkMap)
	}
	return nil
}
