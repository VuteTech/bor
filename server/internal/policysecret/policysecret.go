// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package policysecret keeps the secret fields of policy content
// encrypted at rest. A secret is replaced by an opaque sealed value when
// a policy is saved; the web interface only ever sees the sealed value,
// and the plain text is restored just before a policy is sent to an
// agent over the mTLS policy stream.
package policysecret

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Prefix marks a sealed value.
const Prefix = "bor-sealed:v1:"

// Sealer encrypts and decrypts with the server's key-encryption key.
// *escrow.Service implements it.
type Sealer interface {
	Configured() bool
	Seal(plaintext []byte, volumeID, luksUUID, escrowID string) (wrappedDEK, ciphertext []byte, kekID string, err error)
	Open(wrappedDEK, ciphertext []byte, kekID, volumeID, luksUUID, escrowID string) ([]byte, error)
}

// ErrNoKey is returned when a policy holds a secret and the server has
// no key-encryption key.
var ErrNoKey = errors.New("this policy contains a secret, and the server has no key to encrypt it with: " +
	"set BOR_ESCROW_KEK_FILE (disk_encryption.escrow_kek_file) and restart the server, " +
	"or let users enter the secret themselves")

// The associated data binds a sealed value to its purpose, so a sealed
// recovery key can never be opened as a policy secret or the reverse.
const (
	aadScope = "policy-secret"
	aadKind  = "network"
)

var (
	mu     sync.RWMutex
	sealer Sealer
)

// SetSealer installs the key service. Without one, secrets are refused.
func SetSealer(s Sealer) {
	mu.Lock()
	defer mu.Unlock()
	sealer = s
}

func current() Sealer {
	mu.RLock()
	defer mu.RUnlock()
	return sealer
}

// IsSealed reports whether v is a sealed value.
func IsSealed(v string) bool { return strings.HasPrefix(v, Prefix) }

func seal(plain string) (string, error) {
	s := current()
	if s == nil || !s.Configured() {
		return "", ErrNoKey
	}
	wrapped, ct, kekID, err := s.Seal([]byte(plain), aadScope, aadKind, "")
	if err != nil {
		return "", fmt.Errorf("failed to encrypt a policy secret: %w", err)
	}
	enc := base64.RawURLEncoding
	return Prefix + enc.EncodeToString([]byte(kekID)) + "." + enc.EncodeToString(wrapped) + "." + enc.EncodeToString(ct), nil
}

func open(sealed string) (string, error) {
	s := current()
	if s == nil || !s.Configured() {
		return "", ErrNoKey
	}
	parts := strings.Split(strings.TrimPrefix(sealed, Prefix), ".")
	if len(parts) != 3 {
		return "", errors.New("malformed sealed policy secret")
	}
	enc := base64.RawURLEncoding
	var raw [3][]byte
	for i, p := range parts {
		b, err := enc.DecodeString(p)
		if err != nil {
			return "", errors.New("malformed sealed policy secret")
		}
		raw[i] = b
	}
	plain, err := s.Open(raw[1], raw[2], string(raw[0]), aadScope, aadKind, "")
	if err != nil {
		return "", fmt.Errorf("failed to decrypt a policy secret: %w", err)
	}
	return string(plain), nil
}

// networkSecrets returns pointers to every secret field of the policy.
func networkSecrets(pol *pb.NetworkPolicy) []*string {
	var out []*string
	for _, c := range pol.GetConnections() {
		if w := c.GetWifi(); w != nil {
			out = append(out, &w.Psk)
		}
		if x := c.GetIeee8021X(); x != nil {
			out = append(out, &x.Password, &x.PrivateKeyPassword)
		}
		if w := c.GetWireguard(); w != nil {
			out = append(out, &w.PrivateKey)
			for _, p := range w.GetPeers() {
				out = append(out, &p.PresharedKey)
			}
		}
		if v := c.GetVpn(); v != nil {
			out = append(out, &v.Password, &v.Psk, &v.PrivateKeyPassword, &v.TlsAuthKey, &v.TlsCryptKey)
		}
		if m := c.GetMacsec(); m != nil {
			out = append(out, &m.Cak)
		}
	}
	for _, d := range pol.GetDeviceCertificates() {
		out = append(out, &d.EstPassword, &d.ScepChallenge)
	}
	return out
}

// HasSecrets reports whether content of the given type can hold secrets.
func HasSecrets(policyType string) bool { return policyType == "Network" }

// SealContent encrypts every plain secret in the content and returns
// the content to store. Content of types without secrets, and content
// with nothing to encrypt, is returned unchanged.
func SealContent(policyType, content string) (string, error) {
	if !HasSecrets(policyType) || strings.TrimSpace(content) == "" {
		return content, nil
	}
	var pol pb.NetworkPolicy
	if err := protojson.Unmarshal([]byte(content), &pol); err != nil {
		return "", fmt.Errorf("invalid network policy: %w", err)
	}
	changed := false
	for _, f := range networkSecrets(&pol) {
		if *f == "" || IsSealed(*f) {
			continue
		}
		sealed, err := seal(*f)
		if err != nil {
			return "", err
		}
		*f = sealed
		changed = true
	}
	if !changed {
		return content, nil
	}
	out, err := protojson.MarshalOptions{Multiline: true, Indent: "  "}.Marshal(&pol)
	if err != nil {
		return "", fmt.Errorf("failed to encode network policy: %w", err)
	}
	return string(out), nil
}

// OpenNetwork replaces every sealed secret of the policy by its plain
// text, for delivery to an agent.
func OpenNetwork(pol *pb.NetworkPolicy) error {
	for _, f := range networkSecrets(pol) {
		if !IsSealed(*f) {
			continue
		}
		plain, err := open(*f)
		if err != nil {
			return err
		}
		*f = plain
	}
	return nil
}

// StripContent removes every secret, sealed or plain, from the content.
// Exported policies carry no secrets: a sealed value is only readable by
// the server that made it.
func StripContent(policyType, content string) (string, error) {
	if !HasSecrets(policyType) || strings.TrimSpace(content) == "" {
		return content, nil
	}
	var pol pb.NetworkPolicy
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(content), &pol); err != nil {
		return "", fmt.Errorf("invalid network policy: %w", err)
	}
	changed := false
	for _, f := range networkSecrets(&pol) {
		if *f != "" {
			*f = ""
			changed = true
		}
	}
	if !changed {
		return content, nil
	}
	out, err := protojson.Marshal(&pol)
	if err != nil {
		return "", fmt.Errorf("failed to encode network policy: %w", err)
	}
	return string(out), nil
}
