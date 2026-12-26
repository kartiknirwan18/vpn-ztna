package relay_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/relay"
)

func TestRelayForwardsOpaqueCiphertextAndEnforcesRateLimits(t *testing.T) {
	clk := clock.NewFake(time.Unix(1700000000, 0).UTC())
	// 100 bytes/sec per-peer limit to verify rate limiting explicitly.
	srv := relay.NewServer(clk, slog.Default(), 100, 1000)
	srv.CaptureEnabled = true

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/relay"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Unauthenticated peer is denied (401).
	_, resp, err := websocket.Dial(ctx, wsURL, nil)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err == nil || (resp != nil && resp.StatusCode != http.StatusUnauthorized) {
		t.Fatalf("expected 401 for unauthenticated relay dial, got err=%v resp=%v", err, resp)
	}

	dialPeer := func(nodeID string) *websocket.Conn {
		c, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{
				"X-ZTNA-Tenant-ID": []string{"tenant-1"},
				"X-ZTNA-Node-ID":   []string{nodeID},
			},
		})
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err != nil {
			t.Fatalf("dial peer %s: %v", nodeID, err)
		}
		return c
	}

	peerA := dialPeer("node-a")
	defer func() { _ = peerA.Close(websocket.StatusNormalClosure, "") }()
	peerB := dialPeer("node-b")
	defer func() { _ = peerB.Close(websocket.StatusNormalClosure, "") }()

	opaqueCiphertext := []byte("\x04\x00\x00\x00encrypted-wg-noise-payload-opaque")
	frame := relay.EncodeRelayFrame("node-b", opaqueCiphertext)
	if err := peerA.Write(ctx, websocket.MessageBinary, frame); err != nil {
		t.Fatalf("peerA write: %v", err)
	}

	_, gotFrame, err := peerB.Read(ctx)
	if err != nil {
		t.Fatalf("peerB read: %v", err)
	}
	srcID, payload, err := relay.DecodeRelayFrame(gotFrame)
	if err != nil {
		t.Fatalf("decode relay frame: %v", err)
	}
	if srcID != "node-a" || !bytes.Equal(payload, opaqueCiphertext) {
		t.Fatalf("unexpected forwarded frame: src=%q payload=%x", srcID, payload)
	}

	// Relay observed ONLY the opaque ciphertext bytes.
	if len(srv.ObservedFrames) != 1 || !bytes.Equal(srv.ObservedFrames[0], opaqueCiphertext) {
		t.Fatalf("relay captured unexpected bytes")
	}

	// Exceeding 100 bytes/sec limit drops excess frame.
	bigFrame := relay.EncodeRelayFrame("node-b", make([]byte, 200))
	if err := peerA.Write(ctx, websocket.MessageBinary, bigFrame); err != nil {
		t.Fatal(err)
	}
	shortCtx, shortCancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer shortCancel()
	if _, _, err := peerB.Read(shortCtx); err == nil {
		t.Fatal("expected rate-limited frame to be dropped")
	}
}
