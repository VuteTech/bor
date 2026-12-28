// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package policysecret keeps secrets out of policy content. A secret
// entered in a policy becomes a secret of the secrets manager when the
// policy is saved, and the content keeps a reference to it; the web
// interface only ever sees the reference, and the value is put back
// just before the policy is sent to an agent over the mTLS policy
// stream.
package policysecret

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/VuteTech/Bor/server/internal/escrow"
	"github.com/VuteTech/Bor/server/internal/secrets"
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

// IsSealed reports whether v is protected: a reference to a secret of
// the secrets manager, or a value sealed in place by an earlier version
// of the server.
func IsSealed(v string) bool { return isInline(v) || secrets.IsRef(v) }

// isInline reports whether v is a value sealed in place.
func isInline(v string) bool { return strings.HasPrefix(v, Prefix) }

// Manager is the secrets manager as policy content needs it
// (*secrets.Store implements it).
type Manager interface {
	// CreateForReferrer stores a value the author of a policy entered
	// and returns the id of the new secret.
	CreateForReferrer(ctx context.Context, name, kind string, v secrets.Value) (string, error)
	// CheckContentRefs verifies the secrets the content refers to.
	CheckContentRefs(ctx context.Context, content string) error
}

var manager Manager

// SetManager installs the secrets manager. With one, a secret entered
// in a policy becomes a secret of the manager and the content keeps a
// reference; without one it is sealed in place.
func SetManager(m Manager) {
	mu.Lock()
	defer mu.Unlock()
	manager = m
}

// CheckValues verifies that content passes the checks of its policy
// type with the values of its secrets filled in, when the secrets
// manager can tell.
func CheckValues(ctx context.Context, policyType, content string) error {
	if c, ok := currentManager().(interface {
		CheckContentValues(ctx context.Context, policyType, content string) error
	}); ok {
		return c.CheckContentValues(ctx, policyType, content)
	}
	return nil
}

// Reason says in fixed words why a secret of a policy could not be
// opened or stored. Errors on that path are built next to the values
// they are about, so their text stays out of the log.
func Reason(err error) string {
	var verr *secrets.ValidationError
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrNoKey):
		return "the server has no key-encryption key"
	case errors.Is(err, escrow.ErrUnknownKEK):
		return "the value was sealed with a key-encryption key this server does not know"
	case errors.Is(err, secrets.ErrNameTaken):
		return "a secret with the name of the field exists already"
	case errors.As(err, &verr):
		return "the secrets manager refused the value"
	default:
		return "the value could not be opened or stored"
	}
}

func currentManager() Manager {
	mu.RLock()
	defer mu.RUnlock()
	return manager
}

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

// secretField is one secret field of a policy: where it is, what an
// administrator would call it, and its kind.
type secretField struct {
	p     *string
	label string
	kind  string
}

// networkSecretFields returns every secret field of the policy.
func networkSecretFields(pol *pb.NetworkPolicy) []secretField {
	var out []secretField
	add := func(p *string, label, kind string) { out = append(out, secretField{p: p, label: label, kind: kind}) }
	for _, c := range pol.GetConnections() {
		name := c.GetName()
		if w := c.GetWifi(); w != nil {
			add(&w.Psk, name+" Wi-Fi passphrase", "passphrase")
		}
		if x := c.GetIeee8021X(); x != nil {
			add(&x.Password, name+" 802.1X password", "password")
			add(&x.PrivateKeyPassword, name+" 802.1X key password", "password")
		}
		if w := c.GetWireguard(); w != nil {
			add(&w.PrivateKey, name+" WireGuard private key", "key")
			for i, p := range w.GetPeers() {
				add(&p.PresharedKey, fmt.Sprintf("%s WireGuard preshared key %d", name, i+1), "key")
			}
		}
		if v := c.GetVpn(); v != nil {
			add(&v.Password, name+" VPN password", "password")
			add(&v.Psk, name+" VPN pre-shared key", "key")
			add(&v.PrivateKeyPassword, name+" VPN key password", "password")
			add(&v.TlsAuthKey, name+" OpenVPN tls-auth key", "key")
			add(&v.TlsCryptKey, name+" OpenVPN tls-crypt key", "key")
		}
		if m := c.GetMacsec(); m != nil {
			add(&m.Cak, name+" MACsec key", "key")
		}
	}
	for _, d := range pol.GetDeviceCertificates() {
		add(&d.EstPassword, d.GetName()+" EST password", "password")
		add(&d.ScepChallenge, d.GetName()+" SCEP enrolment password", "password")
	}
	return out
}

// networkSecrets returns pointers to every secret field of the policy.
func networkSecrets(pol *pb.NetworkPolicy) []*string {
	fields := networkSecretFields(pol)
	out := make([]*string, 0, len(fields))
	for _, f := range fields {
		out = append(out, f.p)
	}
	return out
}

// HasSecrets reports whether content of the given type can hold secrets.
func HasSecrets(policyType string) bool { return policyType == "Network" }

// SealContent takes every plain secret out of the content and returns
// the content to store. With the secrets manager, each becomes a named
// secret and the content keeps a reference to it; references that are
// already there are verified. Content of types without secret fields
// may still refer to secrets in any text field.
func SealContent(ctx context.Context, policyType, policyName, content string) (string, error) {
	if strings.TrimSpace(content) == "" {
		return content, nil
	}
	m := currentManager()
	if m != nil {
		if err := m.CheckContentRefs(ctx, content); err != nil {
			return "", err
		}
	}
	if !HasSecrets(policyType) {
		return content, nil
	}
	var pol pb.NetworkPolicy
	if err := protojson.Unmarshal([]byte(content), &pol); err != nil {
		return "", fmt.Errorf("invalid network policy: %w", err)
	}
	changed := false
	for _, f := range networkSecretFields(&pol) {
		v := *f.p
		if v == "" || IsSealed(v) {
			continue
		}
		if secrets.LooksLikeRef(v) {
			return "", fmt.Errorf("%s: this is not a valid reference to a secret", f.label)
		}
		if m == nil {
			sealed, err := seal(v)
			if err != nil {
				return "", err
			}
			*f.p = sealed
		} else {
			id, err := m.CreateForReferrer(ctx, strings.TrimSpace(policyName+": "+f.label), f.kind, secrets.NewValue(v))
			if err != nil {
				return "", err
			}
			*f.p = secrets.Ref(id)
		}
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

// MigrateContent moves the values that an earlier version of the server
// sealed in place into the secrets manager. It reports whether the
// content changed.
func MigrateContent(ctx context.Context, policyType, policyName, content string) (string, bool, error) { //nolint:gocritic // unnamedResult: content, whether it changed, error
	m := currentManager()
	if m == nil || !HasSecrets(policyType) || !strings.Contains(content, Prefix) {
		return content, false, nil
	}
	var pol pb.NetworkPolicy
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(content), &pol); err != nil {
		return "", false, fmt.Errorf("invalid network policy: %w", err)
	}
	changed := false
	for _, f := range networkSecretFields(&pol) {
		if !isInline(*f.p) {
			continue
		}
		plain, err := open(*f.p)
		if err != nil {
			return "", false, err
		}
		id, err := m.CreateForReferrer(ctx, strings.TrimSpace(policyName+": "+f.label), f.kind, secrets.NewValue(plain))
		if err != nil {
			return "", false, err
		}
		*f.p = secrets.Ref(id)
		changed = true
	}
	if !changed {
		return content, false, nil
	}
	out, err := protojson.MarshalOptions{Multiline: true, Indent: "  "}.Marshal(&pol)
	if err != nil {
		return "", false, fmt.Errorf("failed to encode network policy: %w", err)
	}
	return string(out), true, nil
}

// OpenNetwork replaces every secret of the policy that was sealed in
// place by its plain text, for delivery to an agent. References to the
// secrets manager are resolved by the delivery itself, which knows the
// node.
func OpenNetwork(pol *pb.NetworkPolicy) error {
	for _, f := range networkSecrets(pol) {
		if !isInline(*f) {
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

// StripNetwork removes every secret from a Network policy.
func StripNetwork(pol *pb.NetworkPolicy) {
	for _, f := range networkSecrets(pol) {
		*f = ""
	}
}

// StripContent removes every secret, sealed, referenced or plain, from
// the content. Exported policies carry no secrets: a sealed value and a
// reference mean something only to the server that made them.
func StripContent(policyType, content string) (string, error) {
	if strings.TrimSpace(content) == "" {
		return content, nil
	}
	if !HasSecrets(policyType) {
		// Any policy may refer to a secret in a text field.
		if !strings.Contains(content, secrets.RefPrefix) {
			return content, nil
		}
		return secrets.ResolveJSON(content, func(string) (secrets.Value, error) { return secrets.Value{}, nil })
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
