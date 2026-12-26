package wg

import (
	"context"
	"sync"
)

// FakeTunnel is an in-memory Tunnel implementation for unit tests.
// It preserves session tokens for unchanged peers so tests can verify SetPeers diffing.
type FakeTunnel struct {
	mu       sync.Mutex
	up       bool
	cfg      TunnelConfig
	peers    map[Key]PeerConfig
	sessions map[Key]uint64
	nextSess uint64
	DiffLog  []PeerDiff
}

// NewFakeTunnel creates an idle FakeTunnel.
func NewFakeTunnel() *FakeTunnel {
	return &FakeTunnel{
		peers:    make(map[Key]PeerConfig),
		sessions: make(map[Key]uint64),
		nextSess: 1,
	}
}

func (f *FakeTunnel) Up(ctx context.Context, cfg TunnelConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateConfig(cfg); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.up {
		return ErrAlreadyUp
	}
	f.up = true
	f.cfg = cfg
	return nil
}

func (f *FakeTunnel) SetPeers(ctx context.Context, peers []PeerConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.up {
		return ErrNotUp
	}
	diff, next, err := ComputePeerDiff(f.peers, peers)
	if err != nil {
		return err
	}
	for _, k := range diff.Removed {
		delete(f.sessions, k)
	}
	for _, p := range diff.Added {
		f.sessions[p.PublicKey] = f.nextSess
		f.nextSess++
	}
	// Updated peers keep or renegotiate endpoint; unchanged peers keep exact session ID.
	for _, p := range diff.Updated {
		if _, ok := f.sessions[p.PublicKey]; !ok {
			f.sessions[p.PublicKey] = f.nextSess
			f.nextSess++
		}
	}
	f.peers = next
	f.DiffLog = append(f.DiffLog, diff)
	return nil
}

func (f *FakeTunnel) Stats(ctx context.Context) (TunnelStats, error) {
	if err := ctx.Err(); err != nil {
		return TunnelStats{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.up {
		return TunnelStats{}, ErrNotUp
	}
	ps := make(map[Key]PeerStats, len(f.peers))
	for k, p := range f.peers {
		ps[k] = PeerStats{Endpoint: p.Endpoint}
	}
	return TunnelStats{
		InterfaceName: f.cfg.InterfaceName,
		ListenPort:    f.cfg.ListenPort,
		Peers:         ps,
	}, nil
}

func (f *FakeTunnel) Down(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.up = false
	f.peers = make(map[Key]PeerConfig)
	f.sessions = make(map[Key]uint64)
	return nil
}

// SessionID returns the simulated session ID for a peer (0 if absent).
func (f *FakeTunnel) SessionID(k Key) uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sessions[k]
}

// CurrentPeers returns a copy of currently configured peers.
func (f *FakeTunnel) CurrentPeers() []PeerConfig {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]PeerConfig, 0, len(f.peers))
	for _, p := range f.peers {
		out = append(out, clonePeer(p))
	}
	return out
}
