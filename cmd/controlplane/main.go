// Command controlplane hosts identity, policy, coordinator, telemetry, and admin REST API services.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	ztnav1 "github.com/vpn-ztna/vpn-ztna/gen/go/ztna/v1"
	"github.com/vpn-ztna/vpn-ztna/internal/api"
	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/coordinator"
	"github.com/vpn-ztna/vpn-ztna/internal/identity"
	"github.com/vpn-ztna/vpn-ztna/internal/posture"
	"github.com/vpn-ztna/vpn-ztna/internal/store"
	"github.com/vpn-ztna/vpn-ztna/internal/telemetry"
	"github.com/vpn-ztna/vpn-ztna/internal/version"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] == "--version" || os.Args[1] == "version" {
		_, _ = fmt.Fprintln(os.Stdout, version.String("controlplane"))
		return
	}
	if os.Args[1] != "serve" {
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (expected serve, version)\n", os.Args[1])
		os.Exit(2)
	}

	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listenAddr := fs.String("listen", ":8443", "gRPC listen address")
	httpAddr := fs.String("http", ":8080", "Admin REST API & metrics listen address")
	dbURL := fs.String("db", os.Getenv("DATABASE_URL"), "PostgreSQL connection URL (in-memory if empty)")
	natsURL := fs.String("nats", os.Getenv("NATS_URL"), "NATS JetStream URL (in-memory if empty)")
	certFile := fs.String("tls-cert", os.Getenv("TLS_CERT_FILE"), "TLS certificate PEM path")
	keyFile := fs.String("tls-key", os.Getenv("TLS_KEY_FILE"), "TLS private key PEM path")
	devBootstrap := fs.Bool("dev-bootstrap", false, "seed a local dev tenant, admin credential, and sample nodes for UI/local testing")
	devToken := fs.String("dev-token", os.Getenv("ZTNA_DEV_TOKEN"), "bearer token to register when -dev-bootstrap is set")
	_ = fs.Parse(os.Args[2:])

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var st store.Store
	if *dbURL != "" {
		pool, err := pgxpool.New(ctx, *dbURL)
		if err != nil {
			logger.Error("connect postgresql", slog.String("error", err.Error()))
			os.Exit(1)
		}
		if err := store.ApplyMigrations(ctx, pool); err != nil {
			logger.Error("apply migrations", slog.String("error", err.Error()))
			os.Exit(1)
		}
		st = store.NewPostgresStore(pool)
	} else {
		st = store.NewMemoryStore()
	}
	defer func() { _ = st.Close() }()

	var bus telemetry.EventBus
	if *natsURL != "" {
		nb, err := telemetry.NewNATSBus(*natsURL)
		if err != nil {
			logger.Error("connect nats", slog.String("error", err.Error()))
			os.Exit(1)
		}
		bus = nb
	} else {
		bus = telemetry.NewMemoryBus()
	}
	defer func() { _ = bus.Close() }()

	mapPub, mapPriv, err := coordinator.GenerateMapSigningKeyPair()
	if err != nil {
		logger.Error("generate map signing key", slog.String("error", err.Error()))
		os.Exit(1)
	}

	idSvc := identity.NewService(st, clock.System(), logger, mapPub)
	coordSvc := coordinator.NewService(st, clock.System(), logger, coordinator.Config{
		SigningPrivateKey: mapPriv,
	})
	notifyFn := func(tid uuid.UUID) { coordSvc.NotifyTenant(tid, 0) }
	oidcMgr := identity.NewOIDCManager(st, clock.System(), logger, notifyFn)

	if mem, ok := st.(*store.MemoryStore); ok {
		mem.OnNotify(coordSvc.NotifyTenant)
	} else if *dbURL != "" {
		go func() {
			if err := coordSvc.ListenPGNotifications(ctx, *dbURL); err != nil && !errors.Is(err, context.Canceled) {
				logger.Warn("pg listen stopped", slog.String("error", err.Error()))
			}
		}()
	}

	tlsCert, err := loadOrGenerateTLS(*certFile, *keyFile)
	if err != nil {
		logger.Error("load TLS cert", slog.String("error", err.Error()))
		os.Exit(1)
	}

	grpcSrv := grpc.NewServer(grpc.Creds(credentials.NewTLS(coordinator.ServerTLSConfig(tlsCert))))
	ztnav1.RegisterEnrolServiceServer(grpcSrv, identity.NewGRPCServer(idSvc))
	ztnav1.RegisterCoordinatorServiceServer(grpcSrv, coordSvc)
	ztnav1.RegisterTelemetryServiceServer(grpcSrv, telemetry.NewGRPCServer(bus, clock.System()))

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		logger.Error("grpc listen failed", slog.String("error", err.Error()))
		os.Exit(1)
	}

	apiSrv := api.NewServer(st, idSvc, oidcMgr, clock.System(), logger, notifyFn)
	if *devBootstrap {
		credVal := *devToken
		if credVal == "" {
			credVal = "ztna-dev-owner-local" // #nosec G101 -- explicit local dev bootstrap convenience default when -dev-bootstrap is passed
		}
		tid, berr := bootstrapDevTenant(ctx, idSvc, apiSrv, credVal)
		if berr != nil {
			logger.Error("dev bootstrap failed", slog.String("error", berr.Error()))
			os.Exit(1)
		}
		_, _ = fmt.Fprintf(os.Stdout, "dev-bootstrap active: tenant=%s bearer=%s\n", tid, credVal)
	}
	httpMux := http.NewServeMux()
	httpMux.Handle("/v1/", apiSrv.Handler())
	httpMux.Handle("/scim/v2/", posture.NewSCIMHandler().Handler())
	httpMux.Handle("/metrics", promhttp.Handler())
	httpMux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	httpSrv := &http.Server{
		Addr:              *httpAddr,
		Handler:           httpMux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		logger.Info("http admin api listening", slog.String("addr", *httpAddr))
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("http serve failed", slog.String("error", err.Error()))
		}
	}()

	logger.Info("controlplane gRPC listening", slog.String("addr", ln.Addr().String()))
	go func() {
		<-ctx.Done()
		grpcSrv.GracefulStop()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(sctx)
	}()
	if err := grpcSrv.Serve(ln); err != nil {
		logger.Error("grpc serve failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

func loadOrGenerateTLS(certPath, keyPath string) (tls.Certificate, error) {
	if certPath != "" && keyPath != "" {
		return tls.LoadX509KeyPair(certPath, keyPath)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "controlplane.local"},
		DNSNames:     []string{"localhost", "controlplane.local", "controlplane"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

func bootstrapDevTenant(ctx context.Context, idSvc *identity.Service, apiSrv *api.Server, bearer string) (uuid.UUID, error) {
	v4, err := netip.ParsePrefix("100.64.0.0/24")
	if err != nil {
		return uuid.Nil, err
	}
	v6, err := netip.ParsePrefix("fd00:100::/64")
	if err != nil {
		return uuid.Nil, err
	}
	ten, err := idSvc.ProvisionTenant(ctx, identity.CreateTenantParams{
		Name:          "dev-local",
		Region:        "local",
		Plan:          "dev",
		OverlayCIDR:   v4,
		OverlayCIDRv6: v6,
		DNSDomain:     "dev.ztna.local",
		AuthMode:      "built-in",
	})
	if err != nil {
		return uuid.Nil, err
	}
	apiSrv.RegisterCredential("dev-owner", ten.ID, api.RoleOwner, bearer, 6000)

	type sampleNode struct {
		name string
		os   string
		tags []string
	}
	samples := []sampleNode{
		{name: "web-prod-1", os: "linux", tags: []string{"tag:web-prod"}},
		{name: "alice-laptop", os: "windows", tags: []string{"tag:engineering"}},
	}
	for _, s := range samples {
		tok, err := idSvc.CreateEnrolmentToken(ctx, identity.CreateTokenParams{
			TenantID: ten.ID,
			Actor:    "dev-bootstrap",
			Tags:     s.tags,
			TTL:      24 * time.Hour,
		})
		if err != nil {
			return uuid.Nil, err
		}
		idPub, idPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return uuid.Nil, err
		}
		var wgPub [32]byte
		if _, err := rand.Read(wgPub[:]); err != nil {
			return uuid.Nil, err
		}
		sig := ed25519.Sign(idPriv, identity.BuildEnrolSignPayload(tok.Value, wgPub[:], s.name))
		if _, err := idSvc.EnrolByToken(ctx, identity.EnrolInput{
			Token:          tok.Value,
			IdentityPubKey: idPub,
			WGPubKey:       wgPub[:],
			Hostname:       s.name,
			OS:             s.os,
			Signature:      sig,
		}); err != nil {
			return uuid.Nil, err
		}
	}
	return ten.ID, nil
}
