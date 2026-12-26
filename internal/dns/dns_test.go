package dns_test

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"

	ztnav1 "github.com/vpn-ztna/vpn-ztna/gen/go/ztna/v1"
	ztnadns "github.com/vpn-ztna/vpn-ztna/internal/dns"
)

type fakeDNSWriter struct {
	msg *dns.Msg
}

func (f *fakeDNSWriter) LocalAddr() net.Addr       { return &net.UDPAddr{} }
func (f *fakeDNSWriter) RemoteAddr() net.Addr      { return &net.UDPAddr{} }
func (f *fakeDNSWriter) WriteMsg(m *dns.Msg) error { f.msg = m; return nil }
func (f *fakeDNSWriter) Write(b []byte) (int, error) {
	return len(b), nil
}
func (f *fakeDNSWriter) Close() error        { return nil }
func (f *fakeDNSWriter) TsigStatus() error   { return nil }
func (f *fakeDNSWriter) TsigTimersOnly(bool) {}
func (f *fakeDNSWriter) Hijack()             {}

func TestDNSResolverAuthorizedNamesNXDOMAINAndRestore(t *testing.T) {
	r := ztnadns.NewResolver("")
	r.UpdateFromNetworkMap(&ztnav1.DnsConfig{
		TenantDomain: "acme.ztna.local",
		Records: []*ztnav1.DnsRecord{
			{Name: "node-b", Ip: "100.64.0.3", Ipv6: "fd00:100::3"},
		},
	})

	// 1. Short name resolves.
	w1 := &fakeDNSWriter{}
	q1 := new(dns.Msg)
	q1.SetQuestion("node-b.", dns.TypeA)
	r.ServeDNS(w1, q1)
	if len(w1.msg.Answer) != 1 || w1.msg.Answer[0].(*dns.A).A.String() != "100.64.0.3" {
		t.Fatalf("short name failed: %+v", w1.msg)
	}

	// 2. Full tenant FQDN resolves.
	w2 := &fakeDNSWriter{}
	q2 := new(dns.Msg)
	q2.SetQuestion("node-b.acme.ztna.local.", dns.TypeA)
	r.ServeDNS(w2, q2)
	if len(w2.msg.Answer) != 1 || w2.msg.Answer[0].(*dns.A).A.String() != "100.64.0.3" {
		t.Fatalf("FQDN failed: %+v", w2.msg)
	}

	// 3. Unauthorized node inside tenant domain returns NXDOMAIN.
	w3 := &fakeDNSWriter{}
	q3 := new(dns.Msg)
	q3.SetQuestion("secret-db.acme.ztna.local.", dns.TypeA)
	r.ServeDNS(w3, q3)
	if w3.msg.Rcode != dns.RcodeNameError || len(w3.msg.Answer) != 0 {
		t.Fatalf("expected NXDOMAIN for unauthorized peer, got rcode=%d ans=%d", w3.msg.Rcode, len(w3.msg.Answer))
	}

	// 4. ResolvConfBackup restores exact original file on stop/crash recovery.
	rcPath := filepath.Join(t.TempDir(), "resolv.conf")
	orig := []byte("nameserver 8.8.8.8\n")
	if err := os.WriteFile(rcPath, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	backup := &ztnadns.ResolvConfBackup{Path: rcPath}
	if err := backup.SaveAndWrite([]byte("nameserver 127.0.0.53\n")); err != nil {
		t.Fatal(err)
	}
	if err := backup.Restore(); err != nil {
		t.Fatal(err)
	}
	restored, _ := os.ReadFile(rcPath)
	if string(restored) != string(orig) {
		t.Fatalf("resolv.conf not restored: got %q, want %q", restored, orig)
	}
}
