// Command relay forwards opaque encrypted WireGuard packets over WebSocket/HTTPS
// and serves STUN Binding probes on UDP 3478.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/relay"
	"github.com/vpn-ztna/vpn-ztna/internal/version"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] == "--version" || os.Args[1] == "version" {
		_, _ = fmt.Fprintln(os.Stdout, version.String("relay"))
		return
	}
	if os.Args[1] != "serve" {
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (expected serve, version)\n", os.Args[1])
		os.Exit(2)
	}

	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	httpAddr := fs.String("http", ":8444", "HTTP/WebSocket relay listen address")
	stunAddr := fs.String("stun", ":3478", "UDP STUN listen address")
	peerBPS := fs.Int64("peer-bps", 10*1024*1024, "per-peer bytes/sec rate limit")
	tenantBPS := fs.Int64("tenant-bps", 50*1024*1024, "per-tenant bytes/sec rate limit")
	_ = fs.Parse(os.Args[2:])

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	udpConn, err := net.ListenUDP("udp", mustUDPAddr(*stunAddr))
	if err != nil {
		logger.Error("listen stun udp", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer func() { _ = udpConn.Close() }()

	go func() {
		if err := relay.ServeSTUN(ctx, udpConn); err != nil {
			logger.Warn("stun exited", slog.String("error", err.Error()))
		}
	}()

	srv := relay.NewServer(clock.System(), logger, *peerBPS, *tenantBPS)
	httpSrv := &http.Server{
		Addr:              *httpAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(sctx)
	}()

	logger.Info("relay listening", slog.String("http", *httpAddr), slog.String("stun", *stunAddr))
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("relay http serve", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

func mustUDPAddr(addr string) *net.UDPAddr {
	u, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return &net.UDPAddr{Port: 3478}
	}
	return u
}
