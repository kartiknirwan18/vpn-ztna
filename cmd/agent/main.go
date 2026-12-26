// Command agent runs the ZTNA mesh node agent CLI and daemon.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	ztnav1 "github.com/vpn-ztna/vpn-ztna/gen/go/ztna/v1"
	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/node"
	"github.com/vpn-ztna/vpn-ztna/internal/version"
	"github.com/vpn-ztna/vpn-ztna/internal/wg"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] == "--version" || os.Args[1] == "version" {
		_, _ = fmt.Fprintln(os.Stdout, version.String("agent"))
		return
	}

	switch os.Args[1] {
	case "enrol":
		runEnrol(os.Args[2:])
	case "up":
		runUp(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (expected enrol, up, version)\n", os.Args[1])
		os.Exit(2)
	}
}

func defaultStatePath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "vpn-ztna", "agent-state.json")
}

func runEnrol(args []string) {
	fs := flag.NewFlagSet("enrol", flag.ExitOnError)
	token := fs.String("token", "", "enrolment token")
	cpAddr := fs.String("controlplane", "127.0.0.1:8443", "controlplane gRPC address")
	statePath := fs.String("state", defaultStatePath(), "agent state file path (0600)")
	hostname := fs.String("hostname", "", "node hostname override")
	caFile := fs.String("ca", "", "controlplane TLS CA PEM file")
	_ = fs.Parse(args)

	if *token == "" {
		fmt.Fprintln(os.Stderr, "--token is required")
		os.Exit(2)
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if *caFile != "" {
		caBytes, err := os.ReadFile(*caFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read CA file: %v\n", err)
			os.Exit(1)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caBytes) {
			fmt.Fprintln(os.Stderr, "invalid CA PEM")
			os.Exit(1)
		}
		tlsCfg.RootCAs = pool
	}

	conn, err := grpc.NewClient(*cpAddr, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect controlplane: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = conn.Close() }()

	st, err := node.EnrolWithToken(context.Background(), ztnav1.NewEnrolServiceClient(conn), *token, *hostname, *statePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "enrol failed: %v\n", err)
		os.Exit(1)
	}
	_, _ = fmt.Fprintf(os.Stdout, "enrolled node %s (%s) overlay=%s/%s\n", st.Name, st.NodeID, st.OverlayIPv4, st.OverlayIPv6)
}

func runUp(args []string) {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	cpAddr := fs.String("controlplane", "127.0.0.1:8443", "controlplane gRPC address")
	statePath := fs.String("state", defaultStatePath(), "agent state file path")
	caFile := fs.String("ca", "", "controlplane TLS CA PEM file")
	ifName := fs.String("iface", "ztna0", "WireGuard interface name")
	_ = fs.Parse(args)

	st, err := node.LoadState(*statePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load state: %v\n", err)
		os.Exit(1)
	}
	var serverCA []byte
	if *caFile != "" {
		serverCA, err = os.ReadFile(*caFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read CA file: %v\n", err)
			os.Exit(1)
		}
	}
	tlsCfg, err := st.ClientTLSConfig(serverCA)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build mTLS config: %v\n", err)
		os.Exit(1)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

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
		logger.Error("init agent", slog.String("error", err.Error()))
		os.Exit(1)
	}
	conn, err := grpc.NewClient(*cpAddr, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		logger.Error("dial controlplane", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer func() { _ = conn.Close() }()

	if err := ag.RunSync(ctx, ztnav1.NewCoordinatorServiceClient(conn)); err != nil {
		logger.Error("sync exited", slog.String("error", err.Error()))
		os.Exit(1)
	}
}
