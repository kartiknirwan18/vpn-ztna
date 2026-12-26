package e2e_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/test/bufconn"

	ztnav1 "github.com/vpn-ztna/vpn-ztna/gen/go/ztna/v1"
	"github.com/vpn-ztna/vpn-ztna/internal/api"
	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/coordinator"
	"github.com/vpn-ztna/vpn-ztna/internal/filter"
	"github.com/vpn-ztna/vpn-ztna/internal/identity"
	"github.com/vpn-ztna/vpn-ztna/internal/node"
	"github.com/vpn-ztna/vpn-ztna/internal/policy"
	"github.com/vpn-ztna/vpn-ztna/internal/store"
	"github.com/vpn-ztna/vpn-ztna/internal/telemetry"
	"github.com/vpn-ztna/vpn-ztna/internal/wg"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type dynamicPolicyProvider struct {
	mu       sync.Mutex
	store    store.Store
	oidc     *identity.OIDCManager
	apiSrv   *api.Server
	clock    clock.Clock
	policies []policy.PolicyInput
}

func (d *dynamicPolicyProvider) CompiledForNode(ctx context.Context, tenantID, nodeID uuid.UUID) (policy.CompiledNodeArtifact, bool, error) {
	var nodes []store.Node
	var tagMap map[uuid.UUID][]string
	if err := d.store.WithTenant(ctx, tenantID, func(ctx context.Context, tx store.TenantStore) error {
		var err error
		nodes, err = tx.ListAllActiveNodes(ctx)
		if err != nil {
			return err
		}
		tagMap, err = tx.ListNodeTagNames(ctx)
		return err
	}); err != nil {
		return policy.CompiledNodeArtifact{}, false, err
	}

	d.mu.Lock()
	pols := append([]policy.PolicyInput(nil), d.policies...)
	d.mu.Unlock()

	var users []policy.UserInput
	seenUsers := make(map[uuid.UUID]bool)
	var nodeInputs []policy.NodeInput

	for _, n := range nodes {
		ni := policy.NodeInput{
			ID:          n.ID,
			Name:        n.Name,
			Tags:        tagMap[n.ID],
			WGPubKey:    n.WGPubKey,
			OverlayIP:   n.OverlayIP,
			OverlayIPv6: n.OverlayIPv6,
			Endpoints:   n.Endpoints,
			Posture:     policy.PostureFacts{Managed: true, DiskEncrypted: true, EDRRunning: true, OS: "linux"},
			Isolated:    d.apiSrv.IsIsolated(n.ID),
			Status:      n.Status,
		}
		if sess, ok := d.oidc.ActiveSessionForNode(n.ID); ok {
			uid := sess.UserID
			ni.UserID = &uid
			ni.Session = policy.SessionState{
				Active:    true,
				MFAMethod: sess.MFAMethod,
				MFAAt:     sess.MFAAt,
				ExpiresAt: sess.ExpiresAt,
			}
			if !seenUsers[uid] {
				seenUsers[uid] = true
				users = append(users, policy.UserInput{
					ID:     uid,
					Email:  sess.Email,
					Status: "active",
					Groups: sess.Groups,
				})
			}
		}
		nodeInputs = append(nodeInputs, ni)
	}

	out, err := policy.Compile(policy.Snapshot{
		TenantID: tenantID,
		Now:      d.clock.Now(),
		Users:    users,
		Nodes:    nodeInputs,
		Policies: pols,
	})
	if err != nil {
		return policy.CompiledNodeArtifact{}, false, err
	}
	art, ok := out.Nodes[nodeID]
	return art, ok, nil
}

func makeTestIPv4TCP(srcIP, dstIP string, srcPort, dstPort uint16) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[9] = byte(filter.ProtoTCP)
	s4 := netip.MustParseAddr(srcIP).As4()
	d4 := netip.MustParseAddr(dstIP).As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	pkt[32] = 0x50
	pkt[33] = 0x02
	return pkt
}

func TestFullEndToEndEnrolOIDCPolicyFilterIsolateAndTelemetry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	st := store.NewMemoryStore()
	clk := clock.NewFake(time.Unix(1700000000, 0).UTC())
	bus := telemetry.NewMemoryBus()
	mapPub, mapPriv, err := coordinator.GenerateMapSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	idSvc := identity.NewService(st, clk, slog.Default(), mapPub)

	tid := uuid.New()
	if _, err := idSvc.ProvisionTenant(ctx, identity.CreateTenantParams{
		TenantID:      tid,
		Name:          "e2e-corp",
		OverlayCIDR:   netip.MustParsePrefix("100.64.0.0/24"),
		OverlayCIDRv6: netip.MustParsePrefix("fd00:90::/64"),
		DNSDomain:     "e2e.ztna.local",
	}); err != nil {
		t.Fatal(err)
	}

	var coordSvc *coordinator.Service
	oidcMgr := identity.NewOIDCManager(st, clk, slog.Default(), func(tenantID uuid.UUID) {
		if coordSvc != nil {
			coordSvc.NotifyTenant(tenantID, 0)
		}
	})
	apiSrv := api.NewServer(st, idSvc, oidcMgr, clk, slog.Default(), func(tenantID uuid.UUID) {
		if coordSvc != nil {
			coordSvc.NotifyTenant(tenantID, 0)
		}
	})
	apiSrv.RegisterCredential("owner", tid, api.RoleOwner, "owner-secret", 100)

	polProv := &dynamicPolicyProvider{
		store:  st,
		oidc:   oidcMgr,
		apiSrv: apiSrv,
		clock:  clk,
		policies: []policy.PolicyInput{{
			ID:        uuid.New(),
			Name:      "eng-to-web-443",
			Enabled:   true,
			Mode:      "enforce",
			Ports:     []uint16{443, 22},
			Protocols: []string{"tcp"},
			CedarText: `permit (principal in Group::"engineering", action == Action::"connect", resource in Tag::"web") when { context.port == 443 && context.protocol == "tcp" };`,
		}},
	}
	coordSvc = coordinator.NewService(st, clk, slog.Default(), coordinator.Config{
		SigningPrivateKey: mapPriv,
		PolicyProvider:    polProv,
	})
	st.OnNotify(coordSvc.NotifyTenant)

	// Start in-memory mTLS gRPC server via bufconn.
	caPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "e2e-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	caCert, _ := x509.ParseCertificate(caDER)
	srvPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "cp.e2e.local"},
		DNSNames: []string{"cp.e2e.local"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvPriv.PublicKey, caPriv)
	srvCert := tls.Certificate{Certificate: [][]byte{srvDER, caDER}, PrivateKey: srvPriv}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	grpcSrv := grpc.NewServer(grpc.Creds(credentials.NewTLS(coordinator.ServerTLSConfig(srvCert))))
	ztnav1.RegisterEnrolServiceServer(grpcSrv, identity.NewGRPCServer(idSvc))
	ztnav1.RegisterCoordinatorServiceServer(grpcSrv, coordSvc)
	ztnav1.RegisterTelemetryServiceServer(grpcSrv, telemetry.NewGRPCServer(bus, clk))

	lis := bufconn.Listen(1024 * 1024)
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	dialer := func(c context.Context, _ string) (net.Conn, error) { return lis.DialContext(c) }
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)

	// 1. Enrol tagged server (web) and user device (alice-laptop).
	webTok, _ := idSvc.CreateEnrolmentToken(ctx, identity.CreateTokenParams{TenantID: tid, Tags: []string{"web"}, TTL: time.Hour})
	userTok, _ := idSvc.CreateEnrolmentToken(ctx, identity.CreateTokenParams{TenantID: tid, TTL: time.Hour})

	enrolConn, _ := grpc.NewClient("passthrough:///cp.e2e.local", grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, ServerName: "cp.e2e.local", RootCAs: roots})))
	defer func() { _ = enrolConn.Close() }()

	webState, err := node.EnrolWithToken(ctx, ztnav1.NewEnrolServiceClient(enrolConn), webTok.Value, "web-1", "")
	if err != nil {
		t.Fatal(err)
	}
	aliceState, err := node.EnrolWithToken(ctx, ztnav1.NewEnrolServiceClient(enrolConn), userTok.Value, "alice-laptop", "")
	if err != nil {
		t.Fatal(err)
	}

	// Start web-1 agent with packet filter attached.
	webTun := wg.NewFakeTunnel()
	webPriv, _ := webState.WGPrivateKey()
	webPfxs, _ := webState.OverlayPrefixes()
	_ = webTun.Up(ctx, wg.TunnelConfig{InterfaceName: "wg0", PrivateKey: webPriv, Addresses: webPfxs})
	webFilter := filter.NewUserspaceFilter(clk)
	webAgent, _ := node.NewAgent(webState, webTun, clk, slog.Default())
	webAgent.SetFilter(webFilter)

	webApplied := make(chan uint64, 8)
	webAgent.OnMapApplied(func(v uint64, _ bool) { webApplied <- v })

	webTLS, _ := webState.ClientTLSConfig(caPEM)
	webTLS.ServerName = "cp.e2e.local"
	webSyncConn, _ := grpc.NewClient("passthrough:///cp.e2e.local", grpc.WithContextDialer(dialer), grpc.WithTransportCredentials(credentials.NewTLS(webTLS)))
	defer func() { _ = webSyncConn.Close() }()
	syncErr := make(chan error, 1)
	go func() { syncErr <- webAgent.RunSync(ctx, ztnav1.NewCoordinatorServiceClient(webSyncConn)) }()
	select {
	case <-webApplied:
	case err := <-syncErr:
		t.Fatalf("webAgent RunSync failed early: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for initial web-1 network map")
	}

	// 2. Sign in Alice via OIDC + PKCE against TestOIDCProvider.
	idp, err := identity.NewTestOIDCProvider("https://idp.e2e", "ztna", clk)
	if err != nil {
		t.Fatal(err)
	}
	oidcMgr.ConfigureProvider(identity.OIDCProviderConfig{
		TenantID: tid, Issuer: "https://idp.e2e", ClientID: "ztna",
		HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			idp.Handler().ServeHTTP(rec, r)
			return rec.Result(), nil
		})},
	})
	authURL, state, err := oidcMgr.StartAuth(ctx, tid, "http://127.0.0.1:45555/cb")
	if err != nil {
		t.Fatal(err)
	}
	authReq, _ := http.NewRequest(http.MethodGet, authURL+"&login_hint=alice@e2e.com&groups=engineering", nil)
	authRec := httptest.NewRecorder()
	idp.Handler().ServeHTTP(authRec, authReq)
	loc, _ := url.Parse(authRec.Header().Get("Location"))
	if _, err := oidcMgr.CompleteAuth(ctx, state, loc.Query().Get("code"), uuid.MustParse(aliceState.NodeID), time.Hour); err != nil {
		t.Fatal(err)
	}

	// Wait for web-1 to receive updated policy + packet filter allowing Alice on 443.
	select {
	case <-webApplied:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for policy map update after OIDC login")
	}

	if v := webFilter.AllowInbound(makeTestIPv4TCP(aliceState.OverlayIPv4, webState.OverlayIPv4, 50000, 443)); v != filter.Allow {
		t.Fatalf("expected port 443 allowed after OIDC login, got %v", v)
	}
	if v := webFilter.AllowInbound(makeTestIPv4TCP(aliceState.OverlayIPv4, webState.OverlayIPv4, 50000, 22)); v != filter.Drop {
		t.Fatalf("expected port 22 dropped by packet filter, got %v", v)
	}

	// 3. Isolate Alice via Response API -> web-1's peer list & filter drop Alice within <2s.
	isoReq, _ := http.NewRequest(http.MethodPost, "/v1/response/isolate", bytes.NewBufferString(`{"device_id":"`+aliceState.NodeID+`","reason":"e2e test"}`))
	isoReq.Header.Set("Authorization", "Bearer owner-secret")
	isoRec := httptest.NewRecorder()
	apiSrv.Handler().ServeHTTP(isoRec, isoReq)
	if isoRec.Code != http.StatusOK {
		t.Fatalf("isolate failed: %d", isoRec.Code)
	}

	select {
	case <-webApplied:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for isolation push (<2s)")
	}
	if v := webFilter.AllowInbound(makeTestIPv4TCP(aliceState.OverlayIPv4, webState.OverlayIPv4, 50000, 443)); v != filter.Drop {
		t.Fatalf("expected port 443 dropped immediately after isolation, got %v", v)
	}
	if gotPeers := len(webTun.CurrentPeers()); gotPeers != 0 {
		t.Fatalf("expected 0 peers on web-1 after Alice isolated, got %d", gotPeers)
	}

	// 4. Verify audit log captures enrol, session_start, and isolate.
	var audits []store.AuditLogEntry
	_ = st.WithTenant(ctx, tid, func(ctx context.Context, tx store.TenantStore) error {
		var err error
		audits, err = tx.ListAuditLog(ctx, 0, 50)
		return err
	})
	actions := map[string]bool{}
	for _, a := range audits {
		actions[a.Action] = true
	}
	for _, want := range []string{"node.enrol", "session.start", "response.isolate"} {
		if !actions[want] {
			t.Fatalf("missing expected audit action %q in %v", want, actions)
		}
	}
	_ = json.Marshal
}
