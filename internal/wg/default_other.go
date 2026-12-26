//go:build !linux

package wg

// NewDefaultTunnel returns the userspace WireGuard tunnel on non-Linux platforms.
func NewDefaultTunnel() (Tunnel, error) {
	return NewUserspaceTunnel(nil), nil
}
