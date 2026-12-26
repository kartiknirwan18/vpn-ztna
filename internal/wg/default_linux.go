//go:build linux

package wg

// NewDefaultTunnel returns the Linux kernel WireGuard tunnel, falling back to userspace if unavailable.
func NewDefaultTunnel() (Tunnel, error) {
	kt, err := NewKernelTunnel()
	if err == nil {
		return kt, nil
	}
	return NewUserspaceTunnel(nil), nil
}
