// Command gateway runs the server agent packaged for subnet router, exit node, and connector roles.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	ztnav1 "github.com/vpn-ztna/vpn-ztna/gen/go/ztna/v1"
	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/filter"
	"github.com/vpn-ztna/vpn-ztna/internal/node"
	"github.com/vpn-ztna/vpn-ztna/internal/roles"
	"github.com/vpn-ztna/vpn-ztna/internal/version"
	"github.com/vpn-ztna/vpn-ztna/internal/wg"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] == "--version" || os.Args[1] == "version" {
		_, _ = fmt.Fprintln(os.Stdout, version.String("gateway"))
		return
	}
	if os.Args[1] != "serve" {
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (expected serve, version)\n", os.Args[1])
		os.Exit(2)
	}

	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cpAddr := fs.String("controlplane", "127.0.0.1:8443", "controlplane gRPC address")
	statePath := fs.String("state", "/var/lib/vpn-ztna/gateway-state.json", "gateway state file path")
	caFile := fs.String("ca", "", "controlplane TLS CA PEM")
	roleName := fs.String("role", "subnet_router", "gateway role: subnet_router, exit_node, connector")
	routesRaw := fs.String("routes", "", "comma-separated CIDRs for subnet_router")
	ifName := fs.String("iface", "ztna-gw0", "WireGuard interface name")
	_ = fs.Parse(os.Args[2:])

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	st, err := node.LoadState(*statePath)
	if err != nil {
		logger.Error("load gateway state", slog.String("error", err.Error()))
		os.Exit(1)
	}

	var caPEM []byte
	if *caFile != "" {
		caPEM, err = os.ReadFile(*caFile)
		if err != nil {
			logger.Error("read CA file", slog.String("error", err.Error()))
			os.Exit(1)
		}
	}
	tlsCfg, err := st.ClientTLSConfig(caPEM)
	if err != nil {
		logger.Error("build mTLS config", slog.String("error", err.Error()))
		os.Exit(1)
	}
	_ = tls.VersionTLS13
	_ = x509.NewCertPool

	var routes []netip.Prefix
	for _, r := range strings.Split(*routesRaw, ",") {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		pfx, perr := netip.ParsePrefix(r)
		if perr != nil {
			logger.Error("invalid route CIDR", slog.String("cidr", r))
			os.Exit(2)
		}
		routes = append(routes, pfx)
	}

	roleMgr := roles.NewManager(clock.System(), 5*time.Minute)
	tid, _ := uuid.Parse(st.TenantID)
	nid, _ := uuid.Parse(st.NodeID)
	roleMgr.RequestRole(tid, nid, *roleName, routes, nil)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Install default-drop packet filter before bringing tunnel up.
	pktFilter := filter.NewUserspaceFilter(clock.System())
	defer func() { _ = pktFilter.Close() }()

	tun, err := wg.NewDefaultTunnel()
	if err != nil {
		logger.Error("init tunnel", slog.String("error", err.Error()))
		os.Exit(1)
	}
	wgPriv, err := st.WGPrivateKey()
	if err != nil {
		logger.Error("decode wg key", slog.String("error", err.Error()))
		os.Exit(1)
	}
	pfxs, err := st.OverlayPrefixes()
	if err != nil {
		logger.Error("parse overlay prefixes", slog.String("error", err.Error()))
		os.Exit(1)
	}
	if err := tun.Up(ctx, wg.TunnelConfig{
		InterfaceName: *ifName,
		PrivateKey:    wgPriv,
		MTU:           1280,
		Addresses:     pfxs,
	}); err != nil {
		logger.Error("tunnel up", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer func() { _ = tun.Down(context.Background()) }()

	ag, err := node.NewAgent(st, tun, clock.System(), logger)
	if err != nil {
		logger.Error("init gateway agent", slog.String("error", err.Error()))
		os.Exit(1)
	}
	ag.SetFilter(pktFilter)

	conn, err := grpc.NewClient(*cpAddr, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		logger.Error("dial controlplane", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer func() { _ = conn.Close() }()

	logger.Info("gateway running", slog.String("role", *roleName), slog.String("node_id", st.NodeID))
	if err := ag.RunSync(ctx, ztnav1.NewCoordinatorServiceClient(conn)); err != nil {
		logger.Error("gateway sync exited", slog.String("error", err.Error()))
		os.Exit(1)
	}
}
