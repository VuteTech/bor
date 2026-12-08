// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package secrets keeps the secrets of the server: passwords, keys and
// tokens that policies and the server itself need. A value goes in and
// never comes out through the API; it is encrypted in the database, or
// kept in an external secret store, and handed only to the code that
// uses it: the delivery of a policy to the nodes it is bound to, and
// the server's own connections.
package secrets

import (
	"encoding/json"
	"fmt"
	"log/slog"
)

// Redacted is what a Value shows wherever it is printed.
const Redacted = "[REDACTED]"

// Value is a secret value. It cannot be printed, logged or serialised
// by accident: every formatting and marshalling path yields Redacted.
// The bytes are available through Reveal only.
type Value struct {
	b []byte
}

// NewValue wraps a secret.
func NewValue(s string) Value { return Value{b: []byte(s)} }

// NewValueBytes wraps a secret, taking ownership of b.
func NewValueBytes(b []byte) Value { return Value{b: b} }

// Reveal returns the secret. Call it only where the value is used.
func (v Value) Reveal() []byte { return v.b }

// RevealString returns the secret as a string.
func (v Value) RevealString() string { return string(v.b) }

// IsEmpty reports whether there is no value.
func (v Value) IsEmpty() bool { return len(v.b) == 0 }

// Len returns the length of the value in bytes.
func (v Value) Len() int { return len(v.b) }

// Wipe overwrites the value in memory.
func (v Value) Wipe() {
	for i := range v.b {
		v.b[i] = 0
	}
}

// String implements fmt.Stringer.
func (Value) String() string { return Redacted }

// GoString implements fmt.GoStringer (%#v).
func (Value) GoString() string { return Redacted }

// Format implements fmt.Formatter, so no verb reaches the bytes.
func (Value) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }

// MarshalJSON never serialises the value.
func (Value) MarshalJSON() ([]byte, error) { return json.Marshal(Redacted) }

// MarshalText never serialises the value.
func (Value) MarshalText() ([]byte, error) { return []byte(Redacted), nil }

// LogValue implements slog.LogValuer.
func (Value) LogValue() slog.Value { return slog.StringValue(Redacted) }

// UnmarshalJSON reads a value from a request body.
func (v *Value) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		// The error of the decoder would quote the input.
		return fmt.Errorf("a secret value must be a string")
	}
	v.b = []byte(s)
	return nil
}
