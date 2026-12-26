// Package relay implements the stateless encrypted packet relay (HTTPS/WebSocket 443
// and UDP STUN 3478) with per-peer and per-tenant rate limits and zero payload inspection.
package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/nat"
)

const (
	maxFrameBytes      = 65535
	peerSendQueueDepth = 64
)

var (
	ErrFrameTooShort = errors.New("relay: frame too short")
	ErrRateLimited   = errors.New("relay: rate limit exceeded")
)

type rateWindow struct {
	windowStart time.Time
	bytes       int64
}

type peerConn struct {
	tenantID string
	nodeID   string
	sendCh   chan []byte
}

// Server forwards opaque encrypted frames between authenticated peers without
// parsing payloads or touching any database.
type Server struct {
	clock          clock.Clock
	logger         *slog.Logger
	perPeerBPS     int64
	perTenantBPS   int64
	mu             sync.Mutex
	peers          map[string]*peerConn
	peerRates      map[string]rateWindow
	tenantRates    map[string]rateWindow
	ObservedFrames [][]byte // optional non-nil capture slice for tests only when enabled
	CaptureEnabled bool
}

// NewServer creates a stateless relay Server.
func NewServer(clk clock.Clock, logger *slog.Logger, perPeerBytesPerSec, perTenantBytesPerSec int64) *Server {
	if clk == nil {
		clk = clock.System()
	}
	if logger == nil {
		logger = slog.Default()
	}
	if perPeerBytesPerSec <= 0 {
		perPeerBytesPerSec = 10 * 1024 * 1024
	}
	if perTenantBytesPerSec <= 0 {
		perTenantBytesPerSec = 50 * 1024 * 1024
	}
	return &Server{
		clock:        clk,
		logger:       logger,
		perPeerBPS:   perPeerBytesPerSec,
		perTenantBPS: perTenantBytesPerSec,
		peers:        make(map[string]*peerConn),
		peerRates:    make(map[string]rateWindow),
		tenantRates:  make(map[string]rateWindow),
	}
}

// EncodeRelayFrame wraps an opaque WireGuard ciphertext packet with target node ID header.
// Wire format: [2-byte big-endian targetLen][targetNodeID bytes][opaque ciphertext payload].
func EncodeRelayFrame(targetNodeID string, ciphertext []byte) []byte {
	idBytes := []byte(targetNodeID)
	if len(idBytes) > 0xffff {
		idBytes = idBytes[:0xffff]
	}
	out := make([]byte, 2+len(idBytes)+len(ciphertext))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(idBytes))) // #nosec G115 -- idBytes clamped to <= 0xffff above
	copy(out[2:2+len(idBytes)], idBytes)
	copy(out[2+len(idBytes):], ciphertext)
	return out
}

// DecodeRelayFrame extracts targetNodeID and the opaque ciphertext slice without parsing ciphertext.
func DecodeRelayFrame(frame []byte) (targetNodeID string, ciphertext []byte, err error) {
	if len(frame) < 3 {
		return "", nil, ErrFrameTooShort
	}
	idLen := int(binary.BigEndian.Uint16(frame[0:2]))
	if idLen == 0 || 2+idLen > len(frame) {
		return "", nil, ErrFrameTooShort
	}
	return string(frame[2 : 2+idLen]), frame[2+idLen:], nil
}

// Handler exposes the WebSocket relay endpoint on /relay.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/relay", s.handleWebSocket)
	return mux
}

func (s *Server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	tenantID := r.Header.Get("X-ZTNA-Tenant-ID")
	nodeID := r.Header.Get("X-ZTNA-Node-ID")
	if tenantID == "" || nodeID == "" {
		http.Error(w, "unauthenticated relay peer", http.StatusUnauthorized)
		return
	}

	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = ws.Close(websocket.StatusNormalClosure, "") }()
	ws.SetReadLimit(maxFrameBytes)

	key := tenantID + ":" + nodeID
	pc := &peerConn{
		tenantID: tenantID,
		nodeID:   nodeID,
		sendCh:   make(chan []byte, peerSendQueueDepth),
	}
	s.mu.Lock()
	s.peers[key] = pc
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if cur, ok := s.peers[key]; ok && cur == pc {
			delete(s.peers, key)
		}
		s.mu.Unlock()
	}()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Writer goroutine for outbound opaque frames to this peer.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case pkt := <-pc.sendCh:
				wctx, wcancel := context.WithTimeout(ctx, 5*time.Second)
				err := ws.Write(wctx, websocket.MessageBinary, pkt)
				wcancel()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()

	for {
		typ, data, err := ws.Read(ctx)
		if err != nil {
			return
		}
		if typ != websocket.MessageBinary {
			continue
		}
		targetID, payload, err := DecodeRelayFrame(data)
		if err != nil {
			continue
		}
		if !s.allowBytes(tenantID, nodeID, int64(len(payload))) {
			continue
		}
		s.forward(tenantID, nodeID, targetID, payload)
	}
}

func (s *Server) forward(tenantID, srcNodeID, targetNodeID string, ciphertext []byte) {
	// Prepend sender node ID so receiver knows which peer sent the ciphertext.
	outFrame := EncodeRelayFrame(srcNodeID, ciphertext)

	s.mu.Lock()
	if s.CaptureEnabled {
		cp := make([]byte, len(ciphertext))
		copy(cp, ciphertext)
		s.ObservedFrames = append(s.ObservedFrames, cp)
	}
	dst := s.peers[tenantID+":"+targetNodeID]
	s.mu.Unlock()

	if dst == nil {
		return
	}
	select {
	case dst.sendCh <- outFrame:
	default:
		// Drop oldest/excess frame rather than blocking relay path.
	}
}

func (s *Server) allowBytes(tenantID, nodeID string, n int64) bool {
	now := s.clock.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	pr := s.peerRates[tenantID+":"+nodeID]
	if now.Sub(pr.windowStart) >= time.Second {
		pr = rateWindow{windowStart: now}
	}
	if pr.bytes+n > s.perPeerBPS {
		return false
	}

	tr := s.tenantRates[tenantID]
	if now.Sub(tr.windowStart) >= time.Second {
		tr = rateWindow{windowStart: now}
	}
	if tr.bytes+n > s.perTenantBPS {
		return false
	}

	pr.bytes += n
	tr.bytes += n
	s.peerRates[tenantID+":"+nodeID] = pr
	s.tenantRates[tenantID] = tr
	return true
}

// ServeSTUN runs a lightweight UDP STUN responder on conn until ctx cancels.
func ServeSTUN(ctx context.Context, conn *net.UDPConn) error {
	buf := make([]byte, 1500)
	for {
		if ctx.Err() != nil {
			return nil
		}
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		txID, ok := nat.ParseSTUNBindingRequest(buf[:n])
		if !ok {
			continue
		}
		resp := nat.BuildSTUNBindingResponse(txID, raddr.AddrPort())
		_, _ = conn.WriteToUDP(resp, raddr)
	}
}
