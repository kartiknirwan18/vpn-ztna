// Package dns implements the agent's local split-DNS resolver, answering tenant
// node names from the verified NetworkMap and forwarding private suffixes over the tunnel.
package dns

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	ztnav1 "github.com/vpn-ztna/vpn-ztna/gen/go/ztna/v1"
)

// SystemDNSBackend abstracts OS DNS configuration changes (systemd-resolved / resolv.conf)
// and guarantees exact restoration on stop or crash recovery.
type SystemDNSBackend interface {
	Apply(ctx context.Context, listenAddr string, tenantDomain string, privateSuffixes []string) error
	Restore(ctx context.Context) error
}

// ResolvConfBackup records original /etc/resolv.conf content before modification so it can be restored exactly.
type ResolvConfBackup struct {
	Path     string
	Original []byte
	Existed  bool
}

func (b *ResolvConfBackup) SaveAndWrite(newContent []byte) error {
	orig, err := os.ReadFile(b.Path)
	if err == nil {
		b.Original = orig
		b.Existed = true
	} else if os.IsNotExist(err) {
		b.Existed = false
	} else {
		return err
	}
	return os.WriteFile(b.Path, newContent, 0o644) // #nosec G306 -- resolv.conf must be world-readable (0644) for local DNS stub clients
}

func (b *ResolvConfBackup) Restore() error {
	if !b.Existed {
		if err := os.Remove(b.Path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return os.WriteFile(b.Path, b.Original, 0o644) // #nosec G306 -- restoring original resolv.conf with world-readable 0644 permissions
}

// Resolver serves local DNS queries strictly from the node's authorized NetworkMap.
type Resolver struct {
	mu           sync.RWMutex
	tenantDomain string
	aRecords     map[string]net.IP
	aaaaRecords  map[string]net.IP
	routes       map[string]string // normalized suffix -> resolver IP:port
	upstream     string
}

// NewResolver creates an empty Resolver that forwards non-tenant queries to upstream (e.g. "1.1.1.1:53").
func NewResolver(upstream string) *Resolver {
	return &Resolver{
		aRecords:    make(map[string]net.IP),
		aaaaRecords: make(map[string]net.IP),
		routes:      make(map[string]string),
		upstream:    upstream,
	}
}

// UpdateFromNetworkMap atomically replaces DNS records and split-DNS suffixes from cfg.
// Only nodes present in the authorized NetworkMap exist in the resolver; unauthorized nodes return NXDOMAIN.
func (r *Resolver) UpdateFromNetworkMap(cfg *ztnav1.DnsConfig) {
	a := make(map[string]net.IP)
	aaaa := make(map[string]net.IP)
	routes := make(map[string]string)
	domain := ""

	if cfg != nil {
		domain = strings.TrimSuffix(strings.ToLower(cfg.GetTenantDomain()), ".")
		for _, rec := range cfg.GetRecords() {
			short := strings.ToLower(strings.TrimSuffix(rec.GetName(), "."))
			fqdn := short
			if domain != "" && !strings.Contains(short, ".") {
				fqdn = short + "." + domain
			}
			if addr, err := netip.ParseAddr(rec.GetIp()); err == nil && addr.Is4() {
				ip := net.IP(addr.AsSlice())
				a[short] = ip
				a[fqdn] = ip
			}
			if addr6, err := netip.ParseAddr(rec.GetIpv6()); err == nil && addr6.Is6() {
				ip6 := net.IP(addr6.AsSlice())
				aaaa[short] = ip6
				aaaa[fqdn] = ip6
			}
		}
		for _, rt := range cfg.GetRoutes() {
			sfx := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(rt.GetSuffix(), ".")), ".")
			if sfx != "" && rt.GetResolverIp() != "" {
				routes[sfx] = rt.GetResolverIp()
			}
		}
	}

	r.mu.Lock()
	r.tenantDomain = domain
	r.aRecords = a
	r.aaaaRecords = aaaa
	r.routes = routes
	r.mu.Unlock()
}

// ServeDNS implements miekg/dns.Handler.
func (r *Resolver) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true

	if len(req.Question) == 0 {
		_ = w.WriteMsg(resp)
		return
	}
	q := req.Question[0]
	qname := strings.TrimSuffix(strings.ToLower(q.Name), ".")

	r.mu.RLock()
	domain := r.tenantDomain
	ip4 := r.aRecords[qname]
	ip6 := r.aaaaRecords[qname]
	upstream := r.upstream
	var routeTarget string
	for sfx, rip := range r.routes {
		if qname == sfx || strings.HasSuffix(qname, "."+sfx) {
			routeTarget = rip
			break
		}
	}
	r.mu.RUnlock()

	// Check local tenant records (short name or FQDN under tenantDomain).
	if ip4 != nil || ip6 != nil {
		if q.Qtype == dns.TypeA && ip4 != nil {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
				A:   ip4,
			})
		} else if q.Qtype == dns.TypeAAAA && ip6 != nil {
			resp.Answer = append(resp.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 30},
				AAAA: ip6,
			})
		}
		_ = w.WriteMsg(resp)
		return
	}

	// Names inside the tenant domain that are NOT in the authorized NetworkMap must return NXDOMAIN.
	if domain != "" && (qname == domain || strings.HasSuffix(qname, "."+domain)) {
		resp.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(resp)
		return
	}

	// Private suffix -> forward to site resolver through tunnel; else system upstream.
	target := upstream
	if routeTarget != "" {
		target = routeTarget
		if !strings.Contains(target, ":") {
			target += ":53"
		}
	}
	if target != "" {
		c := &dns.Client{Timeout: 2 * time.Second}
		fwd, _, err := c.Exchange(req, target)
		if err == nil && fwd != nil {
			_ = w.WriteMsg(fwd)
			return
		}
	}

	resp.Rcode = dns.RcodeServerFailure
	_ = w.WriteMsg(resp)
}
