// Package nat implements STUN reflexive endpoint discovery, local/public candidate
// gathering, parallel UDP path probing, and roaming re-probe triggers.
package nat

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

const (
	stunMagicCookie       uint32 = 0x2112A442
	stunBindingRequest    uint16 = 0x0001
	stunBindingResponse   uint16 = 0x0101
	stunAttrXORMappedAddr uint16 = 0x0020
	stunAttrMappedAddr    uint16 = 0x0001
)

var (
	ErrNoDirectPath = errors.New("nat: no direct UDP path succeeded")
	ErrBadSTUN      = errors.New("nat: invalid STUN packet")
)

// Candidate represents a local or reflexive UDP endpoint candidate.
type Candidate struct {
	AddrPort netip.AddrPort
	Kind     string // "host" | "srflx"
}

// ProbeResult reports the lowest-latency reachable peer candidate.
type ProbeResult struct {
	Endpoint string
	RTT      time.Duration
}

// BuildSTUNBindingRequest creates a 20-byte RFC 5389 STUN Binding Request.
func BuildSTUNBindingRequest() (pkt [20]byte, txID [12]byte, err error) {
	if _, err = rand.Read(txID[:]); err != nil {
		return pkt, txID, err
	}
	binary.BigEndian.PutUint16(pkt[0:2], stunBindingRequest)
	binary.BigEndian.PutUint16(pkt[2:4], 0)
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	return pkt, txID, nil
}

// ParseSTUNBindingRequest validates an incoming STUN Binding Request and returns its transaction ID.
func ParseSTUNBindingRequest(pkt []byte) (txID [12]byte, ok bool) {
	if len(pkt) < 20 {
		return txID, false
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != stunBindingRequest {
		return txID, false
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != stunMagicCookie {
		return txID, false
	}
	copy(txID[:], pkt[8:20])
	return txID, true
}

// BuildSTUNBindingResponse encodes an RFC 5389 Binding Response with XOR-MAPPED-ADDRESS.
func BuildSTUNBindingResponse(txID [12]byte, clientAddr netip.AddrPort) []byte {
	addr := clientAddr.Addr()
	var attrLen int
	var family byte
	var addrBytes []byte
	if addr.Is4() {
		family = 0x01
		a4 := addr.As4()
		addrBytes = a4[:]
		attrLen = 8
	} else {
		family = 0x02
		a16 := addr.As16()
		addrBytes = a16[:]
		attrLen = 20
	}
	totalAttrLen := 4 + attrLen
	buf := make([]byte, 20+totalAttrLen)
	binary.BigEndian.PutUint16(buf[0:2], stunBindingResponse)
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalAttrLen))
	binary.BigEndian.PutUint32(buf[4:8], stunMagicCookie)
	copy(buf[8:20], txID[:])

	binary.BigEndian.PutUint16(buf[20:22], stunAttrXORMappedAddr)
	binary.BigEndian.PutUint16(buf[22:24], uint16(attrLen))
	buf[24] = 0
	buf[25] = family
	xPort := clientAddr.Port() ^ uint16(stunMagicCookie>>16)
	binary.BigEndian.PutUint16(buf[26:28], xPort)

	var xorMask [16]byte
	binary.BigEndian.PutUint32(xorMask[0:4], stunMagicCookie)
	copy(xorMask[4:16], txID[:])
	for i := 0; i < min(len(addrBytes), len(xorMask)); i++ {
		buf[28+i] = addrBytes[i] ^ xorMask[i] // #nosec G602 -- buf was allocated with 28+len(addrBytes) bytes
	}
	return buf
}

// ParseSTUNBindingResponse extracts the reflexive AddrPort from a STUN Binding Response.
func ParseSTUNBindingResponse(pkt []byte, expectedTxID [12]byte) (netip.AddrPort, error) {
	if len(pkt) < 20 {
		return netip.AddrPort{}, ErrBadSTUN
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != stunBindingResponse {
		return netip.AddrPort{}, ErrBadSTUN
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != stunMagicCookie {
		return netip.AddrPort{}, ErrBadSTUN
	}
	var gotTx [12]byte
	copy(gotTx[:], pkt[8:20])
	if gotTx != expectedTxID {
		return netip.AddrPort{}, ErrBadSTUN
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if 20+msgLen > len(pkt) {
		return netip.AddrPort{}, ErrBadSTUN
	}
	pos := 20
	for pos+4 <= 20+msgLen {
		typ := binary.BigEndian.Uint16(pkt[pos : pos+2])
		alen := int(binary.BigEndian.Uint16(pkt[pos+2 : pos+4]))
		pos += 4
		if pos+alen > 20+msgLen {
			return netip.AddrPort{}, ErrBadSTUN
		}
		val := pkt[pos : pos+alen]
		if typ == stunAttrXORMappedAddr && len(val) >= 8 {
			port := binary.BigEndian.Uint16(val[2:4]) ^ uint16(stunMagicCookie>>16)
			var cookie [4]byte
			binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)
			if val[1] == 0x01 && len(val) == 8 {
				var a4 [4]byte
				for i := 0; i < 4; i++ {
					a4[i] = val[4+i] ^ cookie[i]
				}
				return netip.AddrPortFrom(netip.AddrFrom4(a4), port), nil
			}
			if val[1] == 0x02 && len(val) == 20 {
				var a16 [16]byte
				for i := 0; i < 4; i++ {
					a16[i] = val[4+i] ^ cookie[i]
				}
				for i := 4; i < 16; i++ {
					a16[i] = val[4+i] ^ expectedTxID[i-4]
				}
				return netip.AddrPortFrom(netip.AddrFrom16(a16), port), nil
			}
		}
		if typ == stunAttrMappedAddr && len(val) >= 8 && val[1] == 0x01 {
			port := binary.BigEndian.Uint16(val[2:4])
			var a4 [4]byte
			copy(a4[:], val[4:8])
			return netip.AddrPortFrom(netip.AddrFrom4(a4), port), nil
		}
		pos += (alen + 3) &^ 3
	}
	return netip.AddrPort{}, ErrBadSTUN
}

// DiscoverPublicEndpoint sends a STUN Binding Request to stunServer and returns the reflexive endpoint.
func DiscoverPublicEndpoint(ctx context.Context, conn *net.UDPConn, stunServer string) (netip.AddrPort, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	raddr, err := net.ResolveUDPAddr("udp", stunServer)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("nat: resolve stun server: %w", err)
	}
	req, txID, err := BuildSTUNBindingRequest()
	if err != nil {
		return netip.AddrPort{}, err
	}
	if _, err := conn.WriteToUDP(req[:], raddr); err != nil {
		return netip.AddrPort{}, fmt.Errorf("nat: send stun request: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(dl)
		defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	}
	buf := make([]byte, 512)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("nat: read stun response: %w", err)
	}
	return ParseSTUNBindingResponse(buf[:n], txID)
}

// GatherLocalCandidates enumerates non-loopback local interface addresses paired with wgPort.
func GatherLocalCandidates(wgPort uint16) ([]Candidate, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("nat: list interfaces: %w", err)
	}
	var out []Candidate
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok || addr.IsLinkLocalUnicast() || addr.IsLoopback() {
				continue
			}
			out = append(out, Candidate{
				AddrPort: netip.AddrPortFrom(addr.Unmap(), wgPort),
				Kind:     "host",
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AddrPort.String() < out[j].AddrPort.String() })
	return out, nil
}

// ProbeBestPath races all candidate endpoints in parallel using STUN binding probes
// and returns the lowest-latency working direct UDP endpoint.
func ProbeBestPath(ctx context.Context, candidates []string) (ProbeResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if len(candidates) == 0 {
		return ProbeResult{}, ErrNoDirectPath
	}

	var mu sync.Mutex
	var results []ProbeResult
	var wg sync.WaitGroup

	for _, ep := range candidates {
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			raddr, err := net.ResolveUDPAddr("udp", target)
			if err != nil {
				return
			}
			conn, err := net.ListenUDP("udp", nil)
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()

			req, txID, err := BuildSTUNBindingRequest()
			if err != nil {
				return
			}
			start := time.Now()
			if _, err := conn.WriteToUDP(req[:], raddr); err != nil {
				return
			}
			if dl, ok := ctx.Deadline(); ok {
				_ = conn.SetReadDeadline(dl)
			}
			buf := make([]byte, 512)
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if _, err := ParseSTUNBindingResponse(buf[:n], txID); err != nil {
				return
			}
			rtt := time.Since(start)
			mu.Lock()
			results = append(results, ProbeResult{Endpoint: target, RTT: rtt})
			mu.Unlock()
		}(ep)
	}
	wg.Wait()

	if len(results) == 0 {
		return ProbeResult{}, ErrNoDirectPath
	}
	sort.Slice(results, func(i, j int) bool { return results[i].RTT < results[j].RTT })
	return results[0], nil
}
