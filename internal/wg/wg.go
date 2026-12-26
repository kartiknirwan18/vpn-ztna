// Package wg abstracts the WireGuard tunnel data plane behind a single interface
// implemented by the Linux kernel driver, MIT-licensed userspace WireGuard, and a test fake.
package wg

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/crypto/curve25519"
)

var (
	ErrNotUp          = errors.New("wg: tunnel is not up")
	ErrAlreadyUp      = errors.New("wg: tunnel is already up")
	ErrInvalidConfig  = errors.New("wg: invalid tunnel configuration")
	ErrInvalidPeerKey = errors.New("wg: invalid peer public key")
)

// KeyLen is the byte length of a Curve25519 WireGuard key.
const KeyLen = 32

// Key is a 32-byte Curve25519 public or private key.
type Key [KeyLen]byte

// String returns the hex-encoded public representation (do not call on private keys in logs).
func (k Key) Hex() string {
	return hex.EncodeToString(k[:])
}

// GenerateKeyPair creates a fresh Curve25519 WireGuard private/public key pair using crypto/rand.
func GenerateKeyPair() (priv Key, pub Key, err error) {
	if _, err := rand.Read(priv[:]); err != nil {
		return Key{}, Key{}, fmt.Errorf("wg: read random key: %w", err)
	}
	// Standard Curve25519 clamping per WireGuard specification.
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	out, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return Key{}, Key{}, fmt.Errorf("wg: derive public key: %w", err)
	}
	copy(pub[:], out)
	return priv, pub, nil
}

// TunnelConfig configures the local WireGuard interface.
type TunnelConfig struct {
	InterfaceName string
	PrivateKey    Key
	ListenPort    int
	MTU           int
	Addresses     []netip.Prefix
}

// PeerConfig describes one allowed WireGuard peer.
type PeerConfig struct {
	PublicKey           Key
	PresharedKey        *Key
	Endpoint            string // host:port, optional
	AllowedIPs          []netip.Prefix
	PersistentKeepalive time.Duration
}

// TunnelStats summarizes interface and per-peer counters.
type TunnelStats struct {
	InterfaceName string
	ListenPort    int
	Peers         map[Key]PeerStats
}

// PeerStats holds per-peer traffic and handshake metrics.
type PeerStats struct {
	Endpoint      string
	LastHandshake time.Time
	RxBytes       int64
	TxBytes       int64
}

// Tunnel is the minimal WireGuard data-plane contract used by node and gateway cores.
type Tunnel interface {
	Up(ctx context.Context, cfg TunnelConfig) error
	SetPeers(ctx context.Context, peers []PeerConfig) error
	Stats(ctx context.Context) (TunnelStats, error)
	Down(ctx context.Context) error
}

// PeerDiff computes the incremental change from current to desired peers so unchanged
// peers retain their active WireGuard sessions.
type PeerDiff struct {
	Added     []PeerConfig
	Updated   []PeerConfig
	Removed   []Key
	Unchanged []Key
}

// ComputePeerDiff compares current and desired peer maps.
func ComputePeerDiff(current map[Key]PeerConfig, desired []PeerConfig) (PeerDiff, map[Key]PeerConfig, error) {
	next := make(map[Key]PeerConfig, len(desired))
	var zero Key
	for _, p := range desired {
		if p.PublicKey == zero {
			return PeerDiff{}, nil, ErrInvalidPeerKey
		}
		cp := clonePeer(p)
		next[cp.PublicKey] = cp
	}

	var diff PeerDiff
	for k := range current {
		if _, exists := next[k]; !exists {
			diff.Removed = append(diff.Removed, k)
		}
	}
	for k, p := range next {
		old, exists := current[k]
		if !exists {
			diff.Added = append(diff.Added, p)
			continue
		}
		if peersEqual(old, p) {
			diff.Unchanged = append(diff.Unchanged, k)
		} else {
			diff.Updated = append(diff.Updated, p)
		}
	}
	return diff, next, nil
}

func clonePeer(p PeerConfig) PeerConfig {
	out := p
	out.AllowedIPs = slices.Clone(p.AllowedIPs)
	if p.PresharedKey != nil {
		k := *p.PresharedKey
		out.PresharedKey = &k
	}
	return out
}

func peersEqual(a, b PeerConfig) bool {
	if a.PublicKey != b.PublicKey || a.Endpoint != b.Endpoint || a.PersistentKeepalive != b.PersistentKeepalive {
		return false
	}
	if (a.PresharedKey == nil) != (b.PresharedKey == nil) {
		return false
	}
	if a.PresharedKey != nil && *a.PresharedKey != *b.PresharedKey {
		return false
	}
	if len(a.AllowedIPs) != len(b.AllowedIPs) {
		return false
	}
	for i := range a.AllowedIPs {
		if a.AllowedIPs[i] != b.AllowedIPs[i] {
			return false
		}
	}
	return true
}

func validateConfig(cfg TunnelConfig) error {
	var zero Key
	if cfg.InterfaceName == "" || cfg.PrivateKey == zero || len(cfg.Addresses) == 0 {
		return ErrInvalidConfig
	}
	if cfg.ListenPort < 0 || cfg.ListenPort > 65535 {
		return ErrInvalidConfig
	}
	return nil
}
