// Package coordinator manages live agent gRPC Sync streams, versioned NetworkMap
// assembly and diffing, heartbeats, and multi-replica map change fan-out.
package coordinator

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	ztnav1 "github.com/vpn-ztna/vpn-ztna/gen/go/ztna/v1"
)

var (
	ErrInvalidMapSignature = errors.New("coordinator: invalid network map signature")
	ErrStaleMapVersion     = errors.New("coordinator: stale or replayed network map version")
	ErrBaseVersionMismatch = errors.New("coordinator: network map diff base version mismatch")
)

var marshalDeterministic = proto.MarshalOptions{Deterministic: true}

// GenerateMapSigningKeyPair generates an Ed25519 key pair for signing NetworkMaps.
func GenerateMapSigningKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// SignNetworkMap signs m in place with priv over a deterministic canonical representation.
func SignNetworkMap(m *ztnav1.NetworkMap, priv ed25519.PrivateKey) error {
	if m == nil || len(priv) != ed25519.PrivateKeySize {
		return errors.New("coordinator: invalid map or signing key")
	}
	payload, err := canonicalMapBytes(m)
	if err != nil {
		return err
	}
	m.Signature = ed25519.Sign(priv, payload)
	return nil
}

// VerifyNetworkMap verifies m.Signature against pub.
func VerifyNetworkMap(m *ztnav1.NetworkMap, pub ed25519.PublicKey) error {
	if m == nil || len(pub) != ed25519.PublicKeySize || len(m.Signature) != ed25519.SignatureSize {
		return ErrInvalidMapSignature
	}
	payload, err := canonicalMapBytes(m)
	if err != nil {
		return ErrInvalidMapSignature
	}
	if !ed25519.Verify(pub, payload, m.Signature) {
		return ErrInvalidMapSignature
	}
	return nil
}

// SignNetworkMapDiff signs d in place with priv.
func SignNetworkMapDiff(d *ztnav1.NetworkMapDiff, priv ed25519.PrivateKey) error {
	if d == nil || len(priv) != ed25519.PrivateKeySize {
		return errors.New("coordinator: invalid diff or signing key")
	}
	payload, err := canonicalDiffBytes(d)
	if err != nil {
		return err
	}
	d.Signature = ed25519.Sign(priv, payload)
	return nil
}

// VerifyNetworkMapDiff verifies d.Signature against pub.
func VerifyNetworkMapDiff(d *ztnav1.NetworkMapDiff, pub ed25519.PublicKey) error {
	if d == nil || len(pub) != ed25519.PublicKeySize || len(d.Signature) != ed25519.SignatureSize {
		return ErrInvalidMapSignature
	}
	payload, err := canonicalDiffBytes(d)
	if err != nil {
		return ErrInvalidMapSignature
	}
	if !ed25519.Verify(pub, payload, d.Signature) {
		return ErrInvalidMapSignature
	}
	return nil
}

func canonicalMapBytes(m *ztnav1.NetworkMap) ([]byte, error) {
	cp := proto.Clone(m).(*ztnav1.NetworkMap)
	cp.Signature = nil
	cp.TenantSignature = nil
	raw, err := marshalDeterministic.Marshal(cp)
	if err != nil {
		return nil, fmt.Errorf("coordinator: marshal network map: %w", err)
	}
	out := make([]byte, 0, len("ztna-netmap-v1\x00")+len(raw))
	out = append(out, "ztna-netmap-v1\x00"...)
	out = append(out, raw...)
	return out, nil
}

func canonicalDiffBytes(d *ztnav1.NetworkMapDiff) ([]byte, error) {
	cp := proto.Clone(d).(*ztnav1.NetworkMapDiff)
	cp.Signature = nil
	cp.TenantSignature = nil
	raw, err := marshalDeterministic.Marshal(cp)
	if err != nil {
		return nil, fmt.Errorf("coordinator: marshal network map diff: %w", err)
	}
	out := make([]byte, 0, len("ztna-netmap-diff-v1\x00")+len(raw))
	out = append(out, "ztna-netmap-diff-v1\x00"...)
	out = append(out, raw...)
	return out, nil
}
