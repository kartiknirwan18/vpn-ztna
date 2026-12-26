// Package identity handles tenant CAs, enrolment tokens, node registration,
// overlay address allocation, and device certificate issuance.
package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vpn-ztna/vpn-ztna/internal/clock"
	"github.com/vpn-ztna/vpn-ztna/internal/store"
)

const (
	tokenPrefix            = "ztna_tok_"
	deviceCertTTL          = 30 * 24 * time.Hour
	defaultOverlayPrefixV4 = "100.64.0.0/24"
	defaultOverlayPrefixV6 = "fd00:100::/64"
)

var (
	ErrInvalidToken      = errors.New("identity: invalid, expired, or exhausted enrolment token")
	ErrInvalidPublicKey  = errors.New("identity: invalid public key")
	ErrInvalidSignature  = errors.New("identity: invalid proof-of-possession signature")
	ErrAddressExhausted  = errors.New("identity: overlay address pool exhausted")
	ErrInvalidTenantSpec = errors.New("identity: invalid tenant specification")
)

var nonDNSChars = regexp.MustCompile(`[^a-z0-9-]+`)

// Service provides tenant-scoped identity and enrolment domain operations.
type Service struct {
	store           store.Store
	clock           clock.Clock
	logger          *slog.Logger
	mapVerifyPubKey ed25519.PublicKey
}

// NewService creates an identity Service.
func NewService(st store.Store, clk clock.Clock, logger *slog.Logger, mapVerifyPubKey ed25519.PublicKey) *Service {
	if clk == nil {
		clk = clock.System()
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		store:           st,
		clock:           clk,
		logger:          logger,
		mapVerifyPubKey: mapVerifyPubKey,
	}
}

// CreateTenantParams specifies parameters for provisioning a new tenant and its CA.
type CreateTenantParams struct {
	TenantID      uuid.UUID
	Name          string
	Region        string
	Plan          string
	OverlayCIDR   netip.Prefix
	OverlayCIDRv6 netip.Prefix
	DNSDomain     string
	NodeSigning   bool
	AuthMode      string
}

// ProvisionTenant creates a tenant with an ECDSA P-256 CA certificate and key.
func (s *Service) ProvisionTenant(ctx context.Context, p CreateTenantParams) (store.Tenant, error) {
	if p.TenantID == uuid.Nil {
		p.TenantID = uuid.New()
	}
	if p.Name == "" || p.DNSDomain == "" {
		return store.Tenant{}, ErrInvalidTenantSpec
	}
	if !p.OverlayCIDR.IsValid() {
		p.OverlayCIDR = netip.MustParsePrefix(defaultOverlayPrefixV4)
	}
	if !p.OverlayCIDRv6.IsValid() {
		p.OverlayCIDRv6 = netip.MustParsePrefix(defaultOverlayPrefixV6)
	}

	caCertPEM, caKeyPEM, err := GenerateTenantCA(p.TenantID, p.Name, s.clock.Now())
	if err != nil {
		return store.Tenant{}, fmt.Errorf("identity: generate tenant CA: %w", err)
	}

	var created store.Tenant
	err = s.store.WithTenant(ctx, p.TenantID, func(ctx context.Context, tx store.TenantStore) error {
		t, err := tx.CreateTenant(ctx, store.CreateTenantParams{
			Name:          p.Name,
			Region:        p.Region,
			Plan:          p.Plan,
			OverlayCIDR:   p.OverlayCIDR,
			OverlayCIDRv6: p.OverlayCIDRv6,
			DNSDomain:     p.DNSDomain,
			NodeSigning:   p.NodeSigning,
			AuthMode:      p.AuthMode,
			CACertPEM:     caCertPEM,
			CAKeyEnc:      caKeyPEM,
		})
		if err != nil {
			return err
		}
		if _, err := tx.AppendAuditLog(ctx, store.AppendAuditLogParams{
			Actor:  "system",
			Action: "tenant.provision",
			Target: p.TenantID.String(),
			At:     s.clock.Now(),
		}); err != nil {
			return err
		}
		created = t
		return nil
	})
	if err != nil {
		return store.Tenant{}, fmt.Errorf("identity: provision tenant: %w", err)
	}
	return created, nil
}

// CreateTokenParams specifies options for creating an enrolment token.
type CreateTokenParams struct {
	TenantID  uuid.UUID
	Actor     string
	Tags      []string
	Reusable  bool
	MaxUses   int32
	Ephemeral bool
	TTL       time.Duration
}

// CreatedToken returns the token metadata and the raw token string ONCE.
type CreatedToken struct {
	Token store.EnrolmentToken
	Value string
}

// CreateEnrolmentToken generates a random token, stores only its SHA-256 hash,
// and returns the raw value once.
func (s *Service) CreateEnrolmentToken(ctx context.Context, p CreateTokenParams) (CreatedToken, error) {
	if p.TenantID == uuid.Nil {
		return CreatedToken{}, store.ErrInvalidTenant
	}
	if p.TTL <= 0 {
		p.TTL = 24 * time.Hour
	}
	if p.Actor == "" {
		p.Actor = "admin"
	}

	var rawSecret [32]byte
	if _, err := rand.Read(rawSecret[:]); err != nil {
		return CreatedToken{}, fmt.Errorf("identity: generate token entropy: %w", err)
	}
	tokenValue := tokenPrefix + p.TenantID.String() + "_" + base64.RawURLEncoding.EncodeToString(rawSecret[:])
	sum := sha256.Sum256([]byte(tokenValue))

	now := s.clock.Now()
	var created store.EnrolmentToken
	err := s.store.WithTenant(ctx, p.TenantID, func(ctx context.Context, tx store.TenantStore) error {
		tok, err := tx.CreateEnrolmentToken(ctx, store.CreateEnrolmentTokenParams{
			ID:        uuid.New(),
			Hash:      sum[:],
			Tags:      p.Tags,
			Reusable:  p.Reusable,
			MaxUses:   p.MaxUses,
			Ephemeral: p.Ephemeral,
			ExpiresAt: now.Add(p.TTL),
			CreatedAt: now,
		})
		if err != nil {
			return err
		}
		if _, err := tx.AppendAuditLog(ctx, store.AppendAuditLogParams{
			Actor:  p.Actor,
			Action: "enrolment_token.create",
			Target: tok.ID.String(),
			At:     now,
		}); err != nil {
			return err
		}
		created = tok
		return nil
	})
	if err != nil {
		return CreatedToken{}, fmt.Errorf("identity: create enrolment token: %w", err)
	}
	return CreatedToken{Token: created, Value: tokenValue}, nil
}

// EnrolInput holds validated client inputs for token-based enrolment.
type EnrolInput struct {
	Token          string
	IdentityPubKey []byte
	WGPubKey       []byte
	Hostname       string
	OS             string
	Signature      []byte
}

// EnrolResult holds the newly registered node, signed certificate, and tenant network details.
type EnrolResult struct {
	Node            store.Node
	Tenant          store.Tenant
	DeviceCertPEM   []byte
	CACertPEM       []byte
	MapVerifyPubKey []byte
}

// EnrolByToken validates the enrolment token and proof-of-possession, allocates unique
// overlay IPv4/IPv6 addresses and a DNS-safe name inside a transaction, and issues
// a device certificate signed by the tenant CA.
func (s *Service) EnrolByToken(ctx context.Context, in EnrolInput) (EnrolResult, error) {
	if len(in.IdentityPubKey) != ed25519.PublicKeySize || len(in.WGPubKey) != 32 {
		return EnrolResult{}, ErrInvalidPublicKey
	}
	tenantID, err := ParseTokenTenantID(in.Token)
	if err != nil {
		return EnrolResult{}, ErrInvalidToken
	}

	payload := BuildEnrolSignPayload(in.Token, in.WGPubKey, in.Hostname)
	if !ed25519.Verify(ed25519.PublicKey(in.IdentityPubKey), payload, in.Signature) {
		return EnrolResult{}, ErrInvalidSignature
	}

	sum := sha256.Sum256([]byte(in.Token))
	now := s.clock.Now()

	var res EnrolResult
	err = s.store.WithTenant(ctx, tenantID, func(ctx context.Context, tx store.TenantStore) error {
		tenant, err := tx.GetTenant(ctx)
		if err != nil {
			return ErrInvalidToken
		}

		tok, err := tx.GetEnrolmentTokenByHash(ctx, sum[:])
		if err != nil {
			return ErrInvalidToken
		}
		if subtle.ConstantTimeCompare(tok.Hash, sum[:]) != 1 {
			return ErrInvalidToken
		}
		tok, err = tx.ConsumeEnrolmentToken(ctx, tok.ID, now)
		if err != nil {
			return ErrInvalidToken
		}

		used, err := tx.ListUsedOverlayIPs(ctx)
		if err != nil {
			return err
		}
		ip4, ip6, err := allocateOverlayPair(tenant.OverlayCIDR, tenant.OverlayCIDRv6, used)
		if err != nil {
			return err
		}

		nodeName, err := allocateUniqueDNSName(ctx, tx, in.Hostname)
		if err != nil {
			return err
		}

		nodeID := uuid.New()
		node, err := tx.CreateNode(ctx, store.CreateNodeParams{
			ID:             nodeID,
			Name:           nodeName,
			IdentityPubKey: in.IdentityPubKey,
			WGPubKey:       in.WGPubKey,
			OverlayIP:      ip4,
			OverlayIPv6:    ip6,
			OS:             in.OS,
			Ephemeral:      tok.Ephemeral,
			Status:         "online",
			LastSeen:       now,
		})
		if err != nil {
			return err
		}

		for _, tagName := range tok.Tags {
			tag, err := tx.UpsertTag(ctx, tagName)
			if err != nil {
				return err
			}
			if err := tx.AttachNodeTag(ctx, node.ID, tag.ID); err != nil {
				return err
			}
		}

		certPEM, err := SignDeviceCertificate(tenant.CACertPEM, tenant.CAKeyEnc, tenantID, node.ID, node.Name, ed25519.PublicKey(in.IdentityPubKey), now)
		if err != nil {
			return fmt.Errorf("sign device certificate: %w", err)
		}

		diffBytes, err := json.Marshal(map[string]any{
			"node_name":  node.Name,
			"overlay_ip": node.OverlayIP.String(),
			"tags":       tok.Tags,
			"ephemeral":  tok.Ephemeral,
		})
		if err != nil {
			return err
		}
		if _, err := tx.AppendAuditLog(ctx, store.AppendAuditLogParams{
			Actor:  "token:" + tok.ID.String(),
			Action: "node.enrol",
			Target: node.ID.String(),
			Diff:   diffBytes,
			At:     now,
		}); err != nil {
			return err
		}
		if _, err := tx.InsertOutboxEvent(ctx, "node.enrol", diffBytes, now); err != nil {
			return err
		}
		mapVer, err := tx.IncrementMapVersion(ctx)
		if err != nil {
			return err
		}
		if err := tx.NotifyMapChange(ctx, mapVer); err != nil {
			return err
		}

		res = EnrolResult{
			Node:            node,
			Tenant:          tenant,
			DeviceCertPEM:   certPEM,
			CACertPEM:       tenant.CACertPEM,
			MapVerifyPubKey: s.mapVerifyPubKey,
		}
		return nil
	})
	if err != nil {
		s.logger.WarnContext(ctx, "enrolment denied",
			slog.String("tenant_id", tenantID.String()),
			slog.String("reason", err.Error()),
		)
		return EnrolResult{}, err
	}

	s.logger.InfoContext(ctx, "node enrolled",
		slog.String("tenant_id", tenantID.String()),
		slog.String("device_id", res.Node.ID.String()),
		slog.String("node_name", res.Node.Name),
	)
	return res, nil
}

// ParseTokenTenantID extracts the tenant UUID prefix from a raw enrolment token.
func ParseTokenTenantID(token string) (uuid.UUID, error) {
	if !strings.HasPrefix(token, tokenPrefix) {
		return uuid.Nil, ErrInvalidToken
	}
	rest := strings.TrimPrefix(token, tokenPrefix)
	parts := strings.SplitN(rest, "_", 2)
	if len(parts) != 2 || len(parts[1]) < 16 {
		return uuid.Nil, ErrInvalidToken
	}
	tid, err := uuid.Parse(parts[0])
	if err != nil || tid == uuid.Nil {
		return uuid.Nil, ErrInvalidToken
	}
	return tid, nil
}

// BuildEnrolSignPayload builds the canonical domain-separated byte slice signed by the
// node's Ed25519 identity private key during enrolment.
func BuildEnrolSignPayload(token string, wgPubKey []byte, hostname string) []byte {
	tokHash := sha256.Sum256([]byte(token))
	var out []byte
	out = append(out, []byte("ztna-enrol-v1\x00")...)
	out = append(out, tokHash[:]...)
	out = append(out, wgPubKey...)
	out = append(out, []byte(hostname)...)
	return out
}

// SanitizeDNSName normalizes a hostname into an RFC 1123 DNS-safe label.
func SanitizeDNSName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.IndexByte(s, '.'); idx > 0 {
		s = s[:idx]
	}
	s = nonDNSChars.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		s = "node"
	}
	if len(s) > 54 {
		s = strings.TrimRight(s[:54], "-")
	}
	return s
}

func allocateUniqueDNSName(ctx context.Context, tx store.TenantStore, hint string) (string, error) {
	base := SanitizeDNSName(hint)
	candidate := base
	for i := 1; i <= 1000; i++ {
		if i > 1 {
			candidate = fmt.Sprintf("%s-%d", base, i)
		}
		_, err := tx.GetNodeByName(ctx, candidate)
		if errors.Is(err, store.ErrNotFound) {
			return candidate, nil
		}
		if err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%s-%s", base, uuid.NewString()[:8]), nil
}

func allocateOverlayPair(v4Prefix, v6Prefix netip.Prefix, used []store.OverlayIPPair) (netip.Addr, netip.Addr, error) {
	used4 := make(map[netip.Addr]struct{}, len(used))
	used6 := make(map[netip.Addr]struct{}, len(used))
	for _, u := range used {
		used4[u.IPv4] = struct{}{}
		used6[u.IPv6] = struct{}{}
	}

	ip4, err := nextFreeIPv4(v4Prefix, used4)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	ip6, err := nextFreeIPv6(v6Prefix, used6)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	return ip4, ip6, nil
}

func nextFreeIPv4(prefix netip.Prefix, used map[netip.Addr]struct{}) (netip.Addr, error) {
	masked := prefix.Masked()
	if !masked.Addr().Is4() {
		return netip.Addr{}, ErrAddressExhausted
	}
	base4 := masked.Addr().As4()
	start := binary.BigEndian.Uint32(base4[:])
	hostBits := 32 - masked.Bits()
	if hostBits < 2 {
		return netip.Addr{}, ErrAddressExhausted
	}
	total := uint64(1) << hostBits
	// Skip .0 (network) and .1 (reserved gateway), and broadcast (.total-1).
	for offset := uint64(2); offset < total-1; offset++ {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], start+uint32(offset))
		cand := netip.AddrFrom4(b)
		if _, ok := used[cand]; !ok {
			return cand, nil
		}
	}
	return netip.Addr{}, ErrAddressExhausted
}

func nextFreeIPv6(prefix netip.Prefix, used map[netip.Addr]struct{}) (netip.Addr, error) {
	masked := prefix.Masked()
	if !masked.Addr().Is6() {
		return netip.Addr{}, ErrAddressExhausted
	}
	base := masked.Addr().As16()
	for offset := uint64(2); offset < 65535; offset++ {
		b := base
		low := binary.BigEndian.Uint64(b[8:]) + offset
		binary.BigEndian.PutUint64(b[8:], low)
		cand := netip.AddrFrom16(b)
		if masked.Contains(cand) {
			if _, ok := used[cand]; !ok {
				return cand, nil
			}
		}
	}
	return netip.Addr{}, ErrAddressExhausted
}

// GenerateTenantCA creates an ECDSA P-256 CA certificate and private key PEM pair.
func GenerateTenantCA(tenantID uuid.UUID, tenantName string, now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "ztna-tenant-ca-" + tenantID.String(),
			Organization: []string{tenantName, tenantID.String()},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// SignDeviceCertificate signs a 30-day X.509 client authentication certificate for a node's
// Ed25519 identity key, embedding the SPIFFE-style tenant/node URI SAN.
func SignDeviceCertificate(caCertPEM, caKeyPEM []byte, tenantID, nodeID uuid.UUID, nodeName string, pub ed25519.PublicKey, now time.Time) ([]byte, error) {
	caBlock, _ := pem.Decode(caCertPEM)
	if caBlock == nil {
		return nil, errors.New("invalid CA certificate PEM")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return nil, err
	}
	keyBlock, _ := pem.Decode(caKeyPEM)
	if keyBlock == nil {
		return nil, errors.New("invalid CA key PEM")
	}
	caKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	uri, err := url.Parse(fmt.Sprintf("spiffe://ztna/tenant/%s/node/%s", tenantID.String(), nodeID.String()))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   nodeName,
			Organization: []string{tenantID.String()},
		},
		URIs:        []*url.URL{uri},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    now.Add(deviceCertTTL),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// ParseDeviceIdentity extracts tenantID and nodeID from a verified device X.509 certificate.
func ParseDeviceIdentity(cert *x509.Certificate) (tenantID, nodeID uuid.UUID, err error) {
	if cert == nil {
		return uuid.Nil, uuid.Nil, errors.New("missing device certificate")
	}
	for _, u := range cert.URIs {
		if u.Scheme == "spiffe" && u.Host == "ztna" {
			parts := strings.Split(strings.Trim(u.Path, "/"), "/")
			if len(parts) == 4 && parts[0] == "tenant" && parts[2] == "node" {
				tid, err1 := uuid.Parse(parts[1])
				nid, err2 := uuid.Parse(parts[3])
				if err1 == nil && err2 == nil && tid != uuid.Nil && nid != uuid.Nil {
					return tid, nid, nil
				}
			}
		}
	}
	return uuid.Nil, uuid.Nil, errors.New("device certificate missing valid spiffe URI")
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}
