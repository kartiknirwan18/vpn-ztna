package filter

import (
	"os"

	"golang.zx2c4.com/wireguard/tun"
)

// FilteredTUN wraps a wireguard-go tun.Device so inbound packets from the WireGuard
// tunnel to the OS stack pass through Filter.AllowInbound (default drop) and
// outbound packets from the OS stack to the tunnel update stateful conntrack.
type FilteredTUN struct {
	inner  tun.Device
	filter Filter
}

// WrapTUN wraps inner with f.
func WrapTUN(inner tun.Device, f Filter) *FilteredTUN {
	return &FilteredTUN{inner: inner, filter: f}
}

func (w *FilteredTUN) File() *os.File { return w.inner.File() }

func (w *FilteredTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := w.inner.Read(bufs, sizes, offset)
	for i := 0; i < n; i++ {
		if sizes[i] > 0 {
			w.filter.TrackOutbound(bufs[i][offset : offset+sizes[i]])
		}
	}
	return n, err
}

func (w *FilteredTUN) Write(bufs [][]byte, offset int) (int, error) {
	allowed := make([][]byte, 0, len(bufs))
	for _, b := range bufs {
		if len(b) > offset && w.filter.AllowInbound(b[offset:]) == Allow {
			allowed = append(allowed, b)
		}
	}
	if len(allowed) == 0 {
		return len(bufs), nil
	}
	if _, err := w.inner.Write(allowed, offset); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

func (w *FilteredTUN) MTU() (int, error)        { return w.inner.MTU() }
func (w *FilteredTUN) Name() (string, error)    { return w.inner.Name() }
func (w *FilteredTUN) Events() <-chan tun.Event { return w.inner.Events() }
func (w *FilteredTUN) Close() error             { return w.inner.Close() }
func (w *FilteredTUN) BatchSize() int           { return w.inner.BatchSize() }
