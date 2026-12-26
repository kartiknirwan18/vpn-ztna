// Package node implements the agent service core: enrolment, local state persistence,
// Sync stream management, and verified NetworkMap application to the WireGuard tunnel.
package node

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/vpn-ztna/vpn-ztna/internal/wg"
)

// AgentState holds the minimal on-disk state required by an enrolled node.
// Private keys and device certificates stay on disk with 0600 permissions.
type AgentState struct {
	NodeID             string `json:"node_id"`
	TenantID           string `json:"tenant_id"`
	Name               string `json:"name"`
	DNSDomain          string `json:"dns_domain"`
	OverlayIPv4        string `json:"overlay_ipv4"`
	OverlayIPv6        string `json:"overlay_ipv6"`
	OverlayCIDRv4      string `json:"overlay_cidr_v4"`
	OverlayCIDRv6      string `json:"overlay_cidr_v6"`
	IdentityPrivKeyPEM string `json:"identity_privkey_pem"`
	WGPrivKeyB64       string `json:"wg_privkey_b64"`
	DeviceCertPEM      string `json:"device_cert_pem"`
	CACertPEM          string `json:"ca_cert_pem"`
	MapVerifyPubKeyB64 string `json:"map_verify_pubkey_b64"`
}

// SaveState writes st to path with 0700 parent directory and 0600 file permissions.
func SaveState(path string, st AgentState) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("node: create state dir: %w", err)
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("node: marshal state: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("node: write temp state: %w", err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("node: chmod state: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("node: commit state file: %w", err)
	}
	return nil
}

// LoadState reads and parses AgentState from path.
func LoadState(path string) (AgentState, error) {
	raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- path is the operator-configured agent state file location
	if err != nil {
		return AgentState{}, fmt.Errorf("node: read state file: %w", err)
	}
	var st AgentState
	if err := json.Unmarshal(raw, &st); err != nil {
		return AgentState{}, fmt.Errorf("node: decode state file: %w", err)
	}
	return st, nil
}

// IdentityPrivateKey parses the node's Ed25519 private key.
func (s AgentState) IdentityPrivateKey() (ed25519.PrivateKey, error) {
	block, _ := pem.Decode([]byte(s.IdentityPrivKeyPEM))
	if block == nil {
		return nil, errors.New("node: invalid identity key PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("node: parse pkcs8 identity key: %w", err)
	}
	ed, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("node: identity key is not Ed25519")
	}
	return ed, nil
}

// WGPrivateKey decodes the node's WireGuard Curve25519 private key.
func (s AgentState) WGPrivateKey() (wg.Key, error) {
	raw, err := base64.StdEncoding.DecodeString(s.WGPrivKeyB64)
	if err != nil || len(raw) != wg.KeyLen {
		return wg.Key{}, errors.New("node: invalid wireguard private key")
	}
	var k wg.Key
	copy(k[:], raw)
	return k, nil
}

// MapVerifyPublicKey decodes the pinned control-plane Ed25519 public key.
func (s AgentState) MapVerifyPublicKey() (ed25519.PublicKey, error) {
	if s.MapVerifyPubKeyB64 == "" {
		return nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(s.MapVerifyPubKeyB64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("node: invalid map verify public key")
	}
	return ed25519.PublicKey(raw), nil
}

// ClientTLSConfig builds the mTLS 1.3 client configuration using the enrolled device cert.
func (s AgentState) ClientTLSConfig(serverCAPEM []byte) (*tls.Config, error) {
	priv, err := s.IdentityPrivateKey()
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode([]byte(s.DeviceCertPEM))
	if block == nil {
		return nil, errors.New("node: invalid device certificate PEM")
	}
	cert := tls.Certificate{
		Certificate: [][]byte{block.Bytes},
		PrivateKey:  priv,
	}
	roots := x509.NewCertPool()
	if len(serverCAPEM) > 0 && !roots.AppendCertsFromPEM(serverCAPEM) {
		return nil, errors.New("node: invalid server CA PEM")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      roots,
	}, nil
}

// OverlayPrefixes returns the node's IPv4 and IPv6 overlay host prefixes.
func (s AgentState) OverlayPrefixes() ([]netip.Prefix, error) {
	a4, err := netip.ParseAddr(s.OverlayIPv4)
	if err != nil {
		return nil, fmt.Errorf("node: parse overlay ipv4: %w", err)
	}
	a6, err := netip.ParseAddr(s.OverlayIPv6)
	if err != nil {
		return nil, fmt.Errorf("node: parse overlay ipv6: %w", err)
	}
	return []netip.Prefix{
		netip.PrefixFrom(a4, 32),
		netip.PrefixFrom(a6, 128),
	}, nil
}
