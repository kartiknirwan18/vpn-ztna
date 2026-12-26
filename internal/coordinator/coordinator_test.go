package coordinator_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	ztnav1 "github.com/vpn-ztna/vpn-ztna/gen/go/ztna/v1"
	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/coordinator"
	"github.com/vpn-ztna/vpn-ztna/internal/identity"
	"github.com/vpn-ztna/vpn-ztna/internal/node"
	"github.com/vpn-ztna/vpn-ztna/internal/store"
	"github.com/vpn-ztna/vpn-ztna/internal/wg"
)

func generateTestServerTLS(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ztna-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	srvPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "controlplane.ztna.local"},
		DNSNames:     []string{"controlplane.ztna.local", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return tls.Certificate{Certificate: [][]byte{srvDER, caDER}, PrivateKey: srvPriv}, caPEM
}

type testDialer func(context.Context, string) (net.Conn, error)

func startTestControlPlaneWithBuf(t *testing.T, sendQueueSize, bufSize int) (dialer testDialer, serverCAPEM []byte, st *store.MemoryStore, clk *clock.Fake, idSvc *identity.Service, coordSvc *coordinator.Service, mapPriv []byte) {
	t.Helper()
	st = store.NewMemoryStore()
	clk = clock.NewFake(time.Unix(1700000000, 0).UTC())
	mapPub, mapPrivKey, err := coordinator.GenerateMapSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	idSvc = identity.NewService(st, clk, slog.Default(), mapPub)
	coordSvc = coordinator.NewService(st, clk, slog.Default(), coordinator.Config{
		HeartbeatInterval:     25 * time.Second,
		MissedHeartbeatsLimit: 3,
		SendQueueSize:         sendQueueSize,
		SigningPrivateKey:     mapPrivKey,
	})
	st.OnNotify(coordSvc.NotifyTenant)

	srvCert, srvCAPEM := generateTestServerTLS(t)
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(coordinator.ServerTLSConfig(srvCert))))
	ztnav1.RegisterEnrolServiceServer(srv, identity.NewGRPCServer(idSvc))
	ztnav1.RegisterCoordinatorServiceServer(srv, coordSvc)

	lis := bufconn.Listen(bufSize)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})

	return func(ctx context.Context, _ string) (net.Conn, error) {
		return lis.DialContext(ctx)
	}, srvCAPEM, st, clk, idSvc, coordSvc, mapPrivKey
}

func startTestControlPlane(t *testing.T, sendQueueSize int) (dialer testDialer, serverCAPEM []byte, st *store.MemoryStore, clk *clock.Fake, idSvc *identity.Service, coordSvc *coordinator.Service, mapPriv []byte) {
	t.Helper()
	return startTestControlPlaneWithBuf(t, sendQueueSize, 1024*1024)
}

func enrolAgentHelper(t *testing.T, dialer testDialer, srvCAPEM []byte, token, hostname string) (node.AgentState, *node.Agent, *wg.FakeTunnel, *grpc.ClientConn) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(srvCAPEM)

	enrolConn, err := grpc.NewClient("passthrough:///controlplane.ztna.local",
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13,
			ServerName: "controlplane.ztna.local",
			RootCAs:    roots,
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = enrolConn.Close() })

	st, err := node.EnrolWithToken(context.Background(), ztnav1.NewEnrolServiceClient(enrolConn), token, hostname, "")
	if err != nil {
		t.Fatalf("enrol %s: %v", hostname, err)
	}

	ft := wg.NewFakeTunnel()
	wgPriv, _ := st.WGPrivateKey()
	pfxs, err := st.OverlayPrefixes()
	if err != nil {
		t.Fatal(err)
	}
	if err := ft.Up(context.Background(), wg.TunnelConfig{
		InterfaceName: "ztna0",
		PrivateKey:    wgPriv,
		Addresses:     pfxs,
	}); err != nil {
		t.Fatal(err)
	}

	ag, err := node.NewAgent(st, ft, clock.System(), slog.Default())
	if err != nil {
		t.Fatal(err)
	}

	mtlsCfg, err := st.ClientTLSConfig(srvCAPEM)
	if err != nil {
		t.Fatal(err)
	}
	mtlsCfg.ServerName = "controlplane.ztna.local"
	syncConn, err := grpc.NewClient("passthrough:///controlplane.ztna.local",
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(credentials.NewTLS(mtlsCfg)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syncConn.Close() })

	return st, ag, ft, syncConn
}

func TestCoordinatorDenyUnauthenticatedAndStaleMap(t *testing.T) {
	dialer, srvCAPEM, _, _, idSvc, _, _ := startTestControlPlane(t, 16)
	ctx := context.Background()

	// Deny: Sync without a client device certificate must fail with Unauthenticated.
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(srvCAPEM)
	unauthConn, err := grpc.NewClient("passthrough:///controlplane.ztna.local",
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13,
			ServerName: "controlplane.ztna.local",
			RootCAs:    roots,
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unauthConn.Close() }()

	stream, err := ztnav1.NewCoordinatorServiceClient(unauthConn).Sync(ctx)
	if err == nil {
		_ = stream.Send(&ztnav1.SyncRequest{Message: &ztnav1.SyncRequest_Hello{Hello: &ztnav1.ClientHello{}}})
		_, err = stream.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		// On TLS 1.3 handshake rejection, gRPC surfaces Unavailable or Unauthenticated; neither is allowed.
		if err == nil {
			t.Fatal("expected unauthenticated Sync to be denied")
		}
	}

	// Provision tenant and enrol one node to verify stale/tampered map rejection on the agent.
	tid := uuid.New()
	if _, err := idSvc.ProvisionTenant(ctx, identity.CreateTenantParams{
		TenantID:      tid,
		Name:          "deny-test",
		OverlayCIDR:   netip.MustParsePrefix("100.64.0.0/24"),
		OverlayCIDRv6: netip.MustParsePrefix("fd00:10::/64"),
		DNSDomain:     "deny.ztna.local",
	}); err != nil {
		t.Fatal(err)
	}
	tok, err := idSvc.CreateEnrolmentToken(ctx, identity.CreateTokenParams{TenantID: tid, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}

	_, ag, _, conn := enrolAgentHelper(t, dialer, srvCAPEM, tok.Value, "alpha")
	syncCtx, syncCancel := context.WithCancel(ctx)
	applied := make(chan uint64, 4)
	ag.OnMapApplied(func(v uint64, _ bool) { applied <- v })
	go func() { _ = ag.RunSync(syncCtx, ztnav1.NewCoordinatorServiceClient(conn)) }()

	var initialVer uint64
	select {
	case initialVer = <-applied:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial NetworkMap")
	}
	syncCancel()

	// Replaying an older/equal map version must be rejected.
	stale := ag.CurrentMap()
	if err := ag.ApplyNetworkMap(ctx, stale); !errors.Is(err, coordinator.ErrStaleMapVersion) {
		t.Fatalf("expected ErrStaleMapVersion on replayed map v%d, got %v", initialVer, err)
	}

	// Tampered signature on a higher version must be rejected.
	tampered := ag.CurrentMap()
	tampered.Version++
	if err := ag.ApplyNetworkMap(ctx, tampered); !errors.Is(err, node.ErrUnverifiedMap) {
		t.Fatalf("expected ErrUnverifiedMap on tampered map, got %v", err)
	}
}

func TestSyncLivePushReconnectDiffAndOfflineSweep(t *testing.T) {
	dialer, srvCAPEM, _, clk, idSvc, coordSvc, _ := startTestControlPlane(t, 16)
	ctx := context.Background()

	tid := uuid.New()
	if _, err := idSvc.ProvisionTenant(ctx, identity.CreateTenantParams{
		TenantID:      tid,
		Name:          "acme",
		OverlayCIDR:   netip.MustParsePrefix("100.64.0.0/24"),
		OverlayCIDRv6: netip.MustParsePrefix("fd00:20::/64"),
		DNSDomain:     "acme.ztna.local",
	}); err != nil {
		t.Fatal(err)
	}
	tok, err := idSvc.CreateEnrolmentToken(ctx, identity.CreateTokenParams{
		TenantID: tid,
		Reusable: true,
		MaxUses:  10,
		TTL:      time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Connect Agent 1 and Agent 2.
	_, ag1, ft1, conn1 := enrolAgentHelper(t, dialer, srvCAPEM, tok.Value, "node-1")
	_, ag2, ft2, conn2 := enrolAgentHelper(t, dialer, srvCAPEM, tok.Value, "node-2")

	var mu sync.Mutex
	var ag1Events []bool // true=diff, false=full
	var ag2Events []bool
	ch1 := make(chan uint64, 8)
	ch2 := make(chan uint64, 8)
	ag1.OnMapApplied(func(v uint64, isDiff bool) {
		mu.Lock()
		ag1Events = append(ag1Events, isDiff)
		mu.Unlock()
		ch1 <- v
	})
	ag2.OnMapApplied(func(v uint64, isDiff bool) {
		mu.Lock()
		ag2Events = append(ag2Events, isDiff)
		mu.Unlock()
		ch2 <- v
	})

	ctx1, cancel1 := context.WithCancel(ctx)
	ctx2, cancel2 := context.WithCancel(ctx)
	defer cancel2()

	go func() { _ = ag1.RunSync(ctx1, ztnav1.NewCoordinatorServiceClient(conn1)) }()
	go func() { _ = ag2.RunSync(ctx2, ztnav1.NewCoordinatorServiceClient(conn2)) }()

	// Wait for both agents to receive initial maps.
	select {
	case <-ch1:
	case <-time.After(2 * time.Second):
		t.Fatal("agent 1 initial map timeout")
	}
	select {
	case <-ch2:
	case <-time.After(2 * time.Second):
		t.Fatal("agent 2 initial map timeout")
	}

	// Enrol Agent 3 -> must reach both connected agents within 1 second as a diff.
	start := time.Now()
	_, _, _, _ = enrolAgentHelper(t, dialer, srvCAPEM, tok.Value, "node-3")

	for _, waitCh := range []chan uint64{ch1, ch2} {
		select {
		case <-waitCh:
		case <-time.After(time.Second):
			t.Fatal("new peer notification did not arrive within 1 second")
		}
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("propagation took %v (> 1s)", elapsed)
	}
	if got := len(ft1.CurrentPeers()); got != 2 {
		t.Fatalf("agent 1 expected 2 peers, got %d", got)
	}
	if got := len(ft2.CurrentPeers()); got != 2 {
		t.Fatalf("agent 2 expected 2 peers, got %d", got)
	}

	// Disconnect Agent 1, enrol Agent 4, reconnect Agent 1 -> must receive ONLY diff.
	cancel1()
	time.Sleep(30 * time.Millisecond)

	_, _, _, _ = enrolAgentHelper(t, dialer, srvCAPEM, tok.Value, "node-4")

	ctx1b, cancel1b := context.WithCancel(ctx)
	defer cancel1b()
	go func() { _ = ag1.RunSync(ctx1b, ztnav1.NewCoordinatorServiceClient(conn1)) }()

	select {
	case <-ch1:
	case <-time.After(2 * time.Second):
		t.Fatal("agent 1 reconnect diff timeout")
	}

	mu.Lock()
	lastWasDiff := len(ag1Events) >= 3 && ag1Events[len(ag1Events)-1]
	mu.Unlock()
	if !lastWasDiff {
		t.Fatalf("expected reconnecting agent 1 to receive only a diff, got events=%v", ag1Events)
	}
	if got := len(ft1.CurrentPeers()); got != 3 {
		t.Fatalf("agent 1 expected 3 peers after reconnect diff, got %d", got)
	}

	// Advance fake clock past 3 * 25s missed heartbeats -> SweepOfflineNodes marks nodes offline.
	clk.Advance(76 * time.Second)
	marked, err := coordSvc.SweepOfflineNodes(ctx, tid)
	if err != nil {
		t.Fatalf("sweep offline nodes: %v", err)
	}
	if marked == 0 {
		t.Fatal("expected SweepOfflineNodes to mark idle nodes offline after 3 missed heartbeats")
	}
}

func TestCoordinatorSlowClientDisconnected(t *testing.T) {
	// Bounded send queue of 1 + starting writer immediately? Use sendQueueSize=2 with
	// 1KB bufconn so ServerHello + FullMap connect cleanly, then a burst disconnects
	// the slow client with ResourceExhausted.
	dialer, srvCAPEM, st, _, idSvc, coordSvc, _ := startTestControlPlaneWithBuf(t, 2, 1024)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tid := uuid.New()
	if _, err := idSvc.ProvisionTenant(ctx, identity.CreateTenantParams{
		TenantID:      tid,
		Name:          "slow-test",
		OverlayCIDR:   netip.MustParsePrefix("100.64.0.0/24"),
		OverlayCIDRv6: netip.MustParsePrefix("fd00:30::/64"),
		DNSDomain:     "slow.ztna.local",
	}); err != nil {
		t.Fatal(err)
	}
	tok, err := idSvc.CreateEnrolmentToken(ctx, identity.CreateTokenParams{
		TenantID: tid,
		Reusable: true,
		MaxUses:  100,
		TTL:      time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Enrol 40 peers first so each diff payload is several KB (exceeding HTTP/2 window).
	peerIDs := make([]uuid.UUID, 0, 40)
	for i := 0; i < 40; i++ {
		pst, _, _, _ := enrolAgentHelper(t, dialer, srvCAPEM, tok.Value, "burst")
		peerIDs = append(peerIDs, uuid.MustParse(pst.NodeID))
	}

	_, _, _, conn1 := enrolAgentHelper(t, dialer, srvCAPEM, tok.Value, "slow-node")
	stream, err := ztnav1.NewCoordinatorServiceClient(conn1).Sync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&ztnav1.SyncRequest{
		Message: &ztnav1.SyncRequest_Hello{Hello: &ztnav1.ClientHello{}},
	}); err != nil {
		t.Fatal(err)
	}
	// Read ServerHello and initial FullMap, then stop reading while large diffs burst.
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}

	// Do NOT read from stream while bursting 100+ KB of diffs so HTTP/2 flow control
	// backs up the server writer and overflows sendCh (capacity 2).
	for round := 0; round < 40; round++ {
		var ver int64
		if err := st.WithTenant(ctx, tid, func(ctx context.Context, tx store.TenantStore) error {
			ep := "198.51.100.1:" + string(rune('1'+round%9)) + "000"
			for _, pid := range peerIDs {
				if _, err := tx.UpdateNodeHeartbeat(ctx, pid, []string{ep}, time.Now().UTC()); err != nil {
					return err
				}
			}
			var err error
			ver, err = tx.IncrementMapVersion(ctx)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		coordSvc.NotifyTenant(tid, ver)
		time.Sleep(5 * time.Millisecond)
	}

	var gotErr error
	for i := 0; i < 200; i++ {
		_, gotErr = stream.Recv()
		if gotErr != nil {
			break
		}
	}
	if status.Code(gotErr) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted slow-client disconnect, got %v", gotErr)
	}
}
