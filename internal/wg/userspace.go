package wg

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// TUNFactory creates a tun.Device for a TunnelConfig.
type TUNFactory func(cfg TunnelConfig) (tun.Device, error)

// UserspaceTunnel runs the MIT-licensed wireguard-go device in userspace.
type UserspaceTunnel struct {
	mu         sync.Mutex
	tunFactory TUNFactory
	up         bool
	cfg        TunnelConfig
	tunDev     tun.Device
	dev        *device.Device
	peers      map[Key]PeerConfig
}

// NewUserspaceTunnel creates a UserspaceTunnel. If factory is nil, OS tun.CreateTUN is used.
func NewUserspaceTunnel(factory TUNFactory) *UserspaceTunnel {
	if factory == nil {
		factory = func(cfg TunnelConfig) (tun.Device, error) {
			mtu := cfg.MTU
			if mtu <= 0 {
				mtu = 1280
			}
			return tun.CreateTUN(cfg.InterfaceName, mtu)
		}
	}
	return &UserspaceTunnel{
		tunFactory: factory,
		peers:      make(map[Key]PeerConfig),
	}
}

func (u *UserspaceTunnel) Up(ctx context.Context, cfg TunnelConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateConfig(cfg); err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.up {
		return ErrAlreadyUp
	}

	tdev, err := u.tunFactory(cfg)
	if err != nil {
		return fmt.Errorf("wg: create tun device: %w", err)
	}

	dev := device.NewDevice(tdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	uapi := fmt.Sprintf("private_key=%s\n", hex.EncodeToString(cfg.PrivateKey[:]))
	if cfg.ListenPort > 0 {
		uapi += fmt.Sprintf("listen_port=%d\n", cfg.ListenPort)
	}
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return fmt.Errorf("wg: configure userspace device: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return fmt.Errorf("wg: bring userspace device up: %w", err)
	}

	u.up = true
	u.cfg = cfg
	u.tunDev = tdev
	u.dev = dev
	u.peers = make(map[Key]PeerConfig)
	return nil
}

func (u *UserspaceTunnel) SetPeers(ctx context.Context, peers []PeerConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.up {
		return ErrNotUp
	}

	diff, next, err := ComputePeerDiff(u.peers, peers)
	if err != nil {
		return err
	}

	var sb strings.Builder
	for _, removed := range diff.Removed {
		fmt.Fprintf(&sb, "public_key=%s\nremove=true\n", removed.Hex())
	}
	for _, p := range append(diff.Added, diff.Updated...) {
		fmt.Fprintf(&sb, "public_key=%s\nreplace_allowed_ips=true\n", p.PublicKey.Hex())
		if p.PresharedKey != nil {
			fmt.Fprintf(&sb, "preshared_key=%s\n", p.PresharedKey.Hex())
		}
		if p.Endpoint != "" {
			fmt.Fprintf(&sb, "endpoint=%s\n", p.Endpoint)
		}
		if p.PersistentKeepalive > 0 {
			secs := int(p.PersistentKeepalive / time.Second)
			if secs < 1 {
				secs = 1
			}
			fmt.Fprintf(&sb, "persistent_keepalive_interval=%d\n", secs)
		}
		for _, cidr := range p.AllowedIPs {
			fmt.Fprintf(&sb, "allowed_ip=%s\n", cidr.String())
		}
	}

	if sb.Len() > 0 {
		if err := u.dev.IpcSet(sb.String()); err != nil {
			return fmt.Errorf("wg: apply userspace peer diff: %w", err)
		}
	}

	u.peers = next
	return nil
}

func (u *UserspaceTunnel) Stats(ctx context.Context) (TunnelStats, error) {
	if err := ctx.Err(); err != nil {
		return TunnelStats{}, err
	}
	u.mu.Lock()
	if !u.up {
		u.mu.Unlock()
		return TunnelStats{}, ErrNotUp
	}
	dev := u.dev
	ifName := u.cfg.InterfaceName
	u.mu.Unlock()

	raw, err := dev.IpcGet()
	if err != nil {
		return TunnelStats{}, fmt.Errorf("wg: get userspace stats: %w", err)
	}
	return parseUAPIStats(ifName, raw), nil
}

func (u *UserspaceTunnel) Down(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.up {
		return nil
	}
	u.dev.Close()
	u.up = false
	u.dev = nil
	u.tunDev = nil
	u.peers = make(map[Key]PeerConfig)
	return nil
}

func parseUAPIStats(ifName, raw string) TunnelStats {
	stats := TunnelStats{
		InterfaceName: ifName,
		Peers:         make(map[Key]PeerStats),
	}
	var curKey Key
	var hasPeer bool
	var cur PeerStats
	flush := func() {
		if hasPeer {
			stats.Peers[curKey] = cur
		}
	}

	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "listen_port":
			if port, err := strconv.Atoi(v); err == nil {
				stats.ListenPort = port
			}
		case "public_key":
			flush()
			hasPeer = false
			cur = PeerStats{}
			if rawKey, err := hex.DecodeString(v); err == nil && len(rawKey) == KeyLen {
				copy(curKey[:], rawKey)
				hasPeer = true
			}
		case "endpoint":
			cur.Endpoint = v
		case "rx_bytes":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				cur.RxBytes = n
			}
		case "tx_bytes":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				cur.TxBytes = n
			}
		case "last_handshake_time_sec":
			if sec, err := strconv.ParseInt(v, 10, 64); err == nil && sec > 0 {
				cur.LastHandshake = time.Unix(sec, 0).UTC()
			}
		}
	}
	flush()
	return stats
}

// PrefixFromAddr converts a host address into a /32 or /128 host prefix.
func PrefixFromAddr(addr netip.Addr) netip.Prefix {
	return netip.PrefixFrom(addr, addr.BitLen())
}
