package filter_test

import (
	"testing"

	"github.com/vpn-ztna/vpn-ztna/internal/filter"
)

func FuzzParsePacket(f *testing.F) {
	f.Add(buildIPv4TCP("100.64.0.1", "100.64.0.2", 1234, 443, 0x02))
	f.Add(buildIPv4UDP("100.64.0.1", "100.64.0.2", 53000, 53))
	f.Add(buildIPv4ICMP("100.64.0.1", "100.64.0.2", 8, 99))
	f.Add([]byte{})
	f.Add([]byte{0x60, 0, 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		p := filter.ParsePacket(data)
		if p.Valid && p.Version != 4 && p.Version != 6 {
			t.Fatalf("invalid version %d marked valid", p.Version)
		}
	})
}
