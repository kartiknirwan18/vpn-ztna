//go:build linux

package wg

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var validIfName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,15}$`)

// KernelTunnel configures the Linux kernel WireGuard module via netlink (wgctrl).
type KernelTunnel struct {
	mu     sync.Mutex
	up     bool
	cfg    TunnelConfig
	client *wgctrl.Client
	peers  map[Key]PeerConfig
}

// NewKernelTunnel creates a Linux kernel WireGuard Tunnel implementation.
func NewKernelTunnel() (*KernelTunnel, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("wg: open wgctrl client: %w", err)
	}
	return &KernelTunnel{
		client: c,
		peers:  make(map[Key]PeerConfig),
	}, nil
}

func (k *KernelTunnel) Up(ctx context.Context, cfg TunnelConfig) error {
	if err := validateConfig(cfg); err != nil {
		return err
	}
	if !validIfName.MatchString(cfg.InterfaceName) {
		return fmt.Errorf("%w: invalid interface name", ErrInvalidConfig)
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	if k.up {
		return ErrAlreadyUp
	}

	if err := runIP(ctx, "link", "add", "dev", cfg.InterfaceName, "type", "wireguard"); err != nil {
		return fmt.Errorf("wg: create wireguard link: %w", err)
	}
	rollback := func() {
		_ = runIP(context.Background(), "link", "del", "dev", cfg.InterfaceName)
	}

	if cfg.MTU > 0 {
		if err := runIP(ctx, "link", "set", "dev", cfg.InterfaceName, "mtu", fmt.Sprintf("%d", cfg.MTU)); err != nil {
			rollback()
			return fmt.Errorf("wg: set mtu: %w", err)
		}
	}
	for _, addr := range cfg.Addresses {
		if err := runIP(ctx, "addr", "add", addr.String(), "dev", cfg.InterfaceName); err != nil {
			rollback()
			return fmt.Errorf("wg: assign address %s: %w", addr, err)
		}
	}

	priv := wgtypes.Key(cfg.PrivateKey)
	var listenPort *int
	if cfg.ListenPort > 0 {
		p := cfg.ListenPort
		listenPort = &p
	}
	if err := k.client.ConfigureDevice(cfg.InterfaceName, wgtypes.Config{
		PrivateKey: &priv,
		ListenPort: listenPort,
	}); err != nil {
		rollback()
		return fmt.Errorf("wg: configure device: %w", err)
	}

	if err := runIP(ctx, "link", "set", "dev", cfg.InterfaceName, "up"); err != nil {
		rollback()
		return fmt.Errorf("wg: bring interface up: %w", err)
	}

	k.up = true
	k.cfg = cfg
	k.peers = make(map[Key]PeerConfig)
	return nil
}

func (k *KernelTunnel) SetPeers(ctx context.Context, peers []PeerConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.up {
		return ErrNotUp
	}

	diff, next, err := ComputePeerDiff(k.peers, peers)
	if err != nil {
		return err
	}

	var wgPeers []wgtypes.PeerConfig
	for _, removed := range diff.Removed {
		wgPeers = append(wgPeers, wgtypes.PeerConfig{
			PublicKey: wgtypes.Key(removed),
			Remove:    true,
		})
	}
	for _, p := range append(diff.Added, diff.Updated...) {
		pc, err := toWGTypesPeer(p)
		if err != nil {
			return err
		}
		wgPeers = append(wgPeers, pc)
	}

	if len(wgPeers) > 0 {
		if err := k.client.ConfigureDevice(k.cfg.InterfaceName, wgtypes.Config{
			ReplacePeers: false,
			Peers:        wgPeers,
		}); err != nil {
			return fmt.Errorf("wg: configure peers: %w", err)
		}
	}

	k.peers = next
	return nil
}

func (k *KernelTunnel) Stats(ctx context.Context) (TunnelStats, error) {
	if err := ctx.Err(); err != nil {
		return TunnelStats{}, err
	}
	k.mu.Lock()
	if !k.up {
		k.mu.Unlock()
		return TunnelStats{}, ErrNotUp
	}
	ifName := k.cfg.InterfaceName
	k.mu.Unlock()

	dev, err := k.client.Device(ifName)
	if err != nil {
		return TunnelStats{}, fmt.Errorf("wg: read device stats: %w", err)
	}
	out := TunnelStats{
		InterfaceName: dev.Name,
		ListenPort:    dev.ListenPort,
		Peers:         make(map[Key]PeerStats, len(dev.Peers)),
	}
	for _, p := range dev.Peers {
		ep := ""
		if p.Endpoint != nil {
			ep = p.Endpoint.String()
		}
		out.Peers[Key(p.PublicKey)] = PeerStats{
			Endpoint:      ep,
			LastHandshake: p.LastHandshakeTime,
			RxBytes:       p.ReceiveBytes,
			TxBytes:       p.TransmitBytes,
		}
	}
	return out, nil
}

func (k *KernelTunnel) Down(ctx context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.up {
		return nil
	}
	err := runIP(ctx, "link", "del", "dev", k.cfg.InterfaceName)
	k.up = false
	k.peers = make(map[Key]PeerConfig)
	if err != nil {
		return fmt.Errorf("wg: delete link: %w", err)
	}
	return nil
}

func toWGTypesPeer(p PeerConfig) (wgtypes.PeerConfig, error) {
	var ep *net.UDPAddr
	if p.Endpoint != "" {
		resolved, err := net.ResolveUDPAddr("udp", p.Endpoint)
		if err != nil {
			return wgtypes.PeerConfig{}, fmt.Errorf("wg: resolve peer endpoint %q: %w", p.Endpoint, err)
		}
		ep = resolved
	}
	var psk *wgtypes.Key
	if p.PresharedKey != nil {
		k := wgtypes.Key(*p.PresharedKey)
		psk = &k
	}
	allowed := make([]net.IPNet, 0, len(p.AllowedIPs))
	for _, prefix := range p.AllowedIPs {
		ip := prefix.Addr().AsSlice()
		bits := prefix.Bits()
		maskLen := 32
		if prefix.Addr().Is6() {
			maskLen = 128
		}
		allowed = append(allowed, net.IPNet{
			IP:   net.IP(ip),
			Mask: net.CIDRMask(bits, maskLen),
		})
	}
	var ka *time.Duration
	if p.PersistentKeepalive > 0 {
		d := p.PersistentKeepalive
		ka = &d
	}
	return wgtypes.PeerConfig{
		PublicKey:                   wgtypes.Key(p.PublicKey),
		PresharedKey:                psk,
		Endpoint:                    ep,
		ReplaceAllowedIPs:           true,
		AllowedIPs:                  allowed,
		PersistentKeepaliveInterval: ka,
	}, nil
}

func runIP(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "ip", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ip %v: %w (%s)", args, err, string(out))
	}
	return nil
}
