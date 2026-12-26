// Command proxy runs the identity-aware reverse proxy for clientless web, SSH, and RDP access.
package main

import (
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/proxy"
	"github.com/vpn-ztna/vpn-ztna/internal/version"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] == "--version" || os.Args[1] == "version" {
		_, _ = fmt.Fprintln(os.Stdout, version.String("proxy"))
		return
	}
	if os.Args[1] != "serve" {
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (expected serve, version)\n", os.Args[1])
		os.Exit(2)
	}

	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listenAddr := fs.String("listen", ":8445", "proxy HTTPS/HTTP listen address")
	upstreamRaw := fs.String("upstream", "http://127.0.0.1:8080", "default upstream application URL")
	resourceName := fs.String("resource", "default-app", "protected resource name")
	_ = fs.Parse(os.Args[2:])

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	upstream, err := url.Parse(*upstreamRaw)
	if err != nil {
		logger.Error("parse upstream URL", slog.String("error", err.Error()))
		os.Exit(1)
	}

	var hmacKey [32]byte
	if _, err := rand.Read(hmacKey[:]); err != nil {
		os.Exit(1)
	}

	srv := proxy.NewServer(clock.System(), hmacKey, func(_ context.Context, _, _ uuid.UUID, _, _, _ string) (proxy.AuthDecision, error) {
		// Fail closed unless wired to policy.PolicyService Authorize RPC.
		return proxy.AuthDecision{Allowed: false, Reason: "policy authorizer not configured"}, nil
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv.WebProxyHandler(*resourceName, upstream),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(sctx)
	}()

	logger.Info("access proxy listening", slog.String("addr", *listenAddr))
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("proxy serve", slog.String("error", err.Error()))
		os.Exit(1)
	}
}
