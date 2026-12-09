// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// ClevisInfo is the metadata decoded from a Clevis LUKS2 token's JWE
// protected header - more than `clevis luks list` shows: the pin, URLs,
// threshold, and the signing-key thumbprints of the advertisement embedded
// at bind time. No key material is involved; the JWE payload is
// never touched.
type ClevisInfo struct {
	// Pin is "tang", "sss" or "tpm2".
	Pin string
	// Threshold is the sss "t" (0 when not sss).
	Threshold uint32
	// TangURLs are every Tang server URL found (nested pins included).
	TangURLs []string
	// SigningThumbprints are the RFC 7638 S256 thumbprints of the signing
	// keys in the embedded advertisements. A binding whose thumbprints do
	// not include the registry's preferred key is stale.
	SigningThumbprints []string
	// ExchangeThumbprints are the thumbprints of the exchange keys in the
	// embedded advertisements: the keys the binding can be unlocked with.
	ExchangeThumbprints []string
	// TPM2PCRs and TPM2PCRBank are the PCR binding of a tpm2 pin (nested
	// pins included). HasTPM2 tells a tpm2 pin without PCRs from no tpm2
	// pin at all.
	HasTPM2     bool
	TPM2PCRs    []uint32
	TPM2PCRBank string
	// TopPins are the pins directly under a top-level sss pin, sorted;
	// NestedThreshold is the "t" of an sss pin among them. Together with
	// Threshold they tell "the TPM and Tang" from "any two of three".
	TopPins         []string
	NestedThreshold uint32
	// TPM2Share is the compact JWE of a tpm2 pin directly under a
	// top-level sss pin. Decrypting it exercises the TPM alone, without
	// the other pins. It is ciphertext, not key material.
	TPM2Share string
}

// clevisProtected mirrors the JWE protected header layout Clevis writes.
type clevisProtected struct {
	Clevis struct {
		Pin  string `json:"pin"`
		Tang struct {
			URL string          `json:"url"`
			Adv json.RawMessage `json:"adv"`
		} `json:"tang"`
		SSS struct {
			T    uint32   `json:"t"`
			JWEs []string `json:"jwe"`
		} `json:"sss"`
		TPM2 struct {
			PCRBank string `json:"pcr_bank"`
			// A comma-separated string ("7,14"); a JSON array or a bare
			// number are accepted too.
			PCRIDs json.RawMessage `json:"pcr_ids"`
		} `json:"tpm2"`
	} `json:"clevis"`
}

// clevisJWK is the subset of a JWK needed for RFC 7638 thumbprints.
type clevisJWK struct {
	Kty    string   `json:"kty"`
	Crv    string   `json:"crv"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
	Alg    string   `json:"alg"`
	KeyOps []string `json:"key_ops"`
}

// DecodeClevisProtected decodes a Clevis token's base64url protected header,
// following nested sss JWEs recursively.
func DecodeClevisProtected(protected string) (*ClevisInfo, error) {
	info := &ClevisInfo{}
	if _, err := decodeClevisInto(protected, info, 0); err != nil {
		return nil, err
	}
	sort.Strings(info.TopPins)
	sort.Strings(info.TangURLs)
	sort.Strings(info.SigningThumbprints)
	sort.Strings(info.ExchangeThumbprints)
	return info, nil
}

// decodeClevisInto accumulates pin metadata into info and returns the pin
// of this header. depth caps sss nesting.
func decodeClevisInto(protected string, info *ClevisInfo, depth int) (string, error) {
	if depth > 3 {
		return "", errors.New("luks: clevis sss nesting too deep")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(protected, "="))
	if err != nil {
		return "", fmt.Errorf("luks: clevis protected header: %w", err)
	}
	var hdr clevisProtected
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return "", fmt.Errorf("luks: clevis protected header JSON: %w", err)
	}
	if info.Pin == "" {
		info.Pin = hdr.Clevis.Pin
	}
	switch hdr.Clevis.Pin {
	case "tang":
		if u := hdr.Clevis.Tang.URL; u != "" && !slices.Contains(info.TangURLs, u) {
			info.TangURLs = append(info.TangURLs, u)
		}
		for _, thp := range advExchangeThumbprints(hdr.Clevis.Tang.Adv) {
			if !slices.Contains(info.ExchangeThumbprints, thp) {
				info.ExchangeThumbprints = append(info.ExchangeThumbprints, thp)
			}
		}
		for _, thp := range advSigningThumbprints(hdr.Clevis.Tang.Adv) {
			if !slices.Contains(info.SigningThumbprints, thp) {
				info.SigningThumbprints = append(info.SigningThumbprints, thp)
			}
		}
	case "tpm2":
		info.HasTPM2 = true
		info.TPM2PCRBank = hdr.Clevis.TPM2.PCRBank
		for _, p := range parseClevisPCRIDs(hdr.Clevis.TPM2.PCRIDs) {
			if !slices.Contains(info.TPM2PCRs, p) {
				info.TPM2PCRs = append(info.TPM2PCRs, p)
			}
		}
		slices.Sort(info.TPM2PCRs)
	case "sss":
		switch depth {
		case 0:
			info.Threshold = hdr.Clevis.SSS.T
		case 1:
			info.NestedThreshold = hdr.Clevis.SSS.T
		}
		for _, compact := range hdr.Clevis.SSS.JWEs {
			// Compact JWE: protected.encrypted_key.iv.ciphertext.tag -
			// only the protected header is decoded.
			parts := strings.SplitN(compact, ".", 2)
			if len(parts) == 0 || parts[0] == "" {
				continue
			}
			child, err := decodeClevisInto(parts[0], info, depth+1)
			if err != nil {
				return "", err
			}
			if depth == 0 {
				info.TopPins = append(info.TopPins, child)
				if child == "tpm2" && info.TPM2Share == "" {
					info.TPM2Share = compact
				}
			}
		}
	}
	return hdr.Clevis.Pin, nil
}

// parseClevisPCRIDs reads the pcr_ids of a tpm2 pin: "7,14", [7,14],
// ["7","14"] or 7. Entries that are not PCR indexes are dropped.
func parseClevisPCRIDs(raw json.RawMessage) []uint32 {
	if len(raw) == 0 {
		return nil
	}
	var parts []string
	var s string
	var n uint32
	var nums []json.Number
	switch {
	case json.Unmarshal(raw, &s) == nil:
		parts = strings.Split(s, ",")
	case json.Unmarshal(raw, &n) == nil:
		return []uint32{n}
	default:
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber()
		var anyList []interface{}
		if err := dec.Decode(&anyList); err != nil {
			return nil
		}
		for _, v := range anyList {
			switch t := v.(type) {
			case json.Number:
				nums = append(nums, t)
			case string:
				parts = append(parts, t)
			}
		}
		for _, num := range nums {
			parts = append(parts, num.String())
		}
	}
	var out []uint32
	for _, p := range parts {
		v, err := strconv.ParseUint(strings.TrimSpace(p), 10, 8)
		if err != nil || v > 23 {
			continue
		}
		out = append(out, uint32(v))
	}
	return out
}

// advSigningThumbprints extracts the RFC 7638 thumbprints of the signing
// keys in an embedded Tang advertisement (a bare JWKSet or a JWS whose
// payload is one).
func advSigningThumbprints(adv json.RawMessage) []string {
	return advThumbprints(adv, true)
}

// advExchangeThumbprints extracts the thumbprints of the exchange keys in
// a Tang advertisement.
func advExchangeThumbprints(adv json.RawMessage) []string {
	return advThumbprints(adv, false)
}

func advThumbprints(adv json.RawMessage, signers bool) []string {
	if len(adv) == 0 {
		return nil
	}
	var keySet struct {
		Keys    []*clevisJWK `json:"keys"`
		Payload string       `json:"payload"`
	}
	if err := json.Unmarshal(adv, &keySet); err != nil {
		return nil
	}
	if len(keySet.Keys) == 0 && keySet.Payload != "" {
		// JWS form: the JWKSet is the payload.
		payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(keySet.Payload, "="))
		if err != nil {
			return nil
		}
		if err := json.Unmarshal(payload, &keySet); err != nil {
			return nil
		}
	}
	var out []string
	for _, k := range keySet.Keys {
		if k.Kty != "EC" {
			continue
		}
		isSigner := slices.Contains(k.KeyOps, "verify") ||
			k.Alg == "ES512" || k.Alg == "ES384" || k.Alg == "ES256"
		isExchange := slices.Contains(k.KeyOps, "deriveKey") || k.Alg == "ECMR"
		if (signers && !isSigner) || (!signers && !isExchange) {
			continue
		}
		if thp, err := jwkThumbprint(k); err == nil {
			out = append(out, thp)
		}
	}
	return out
}

// jwkThumbprint computes the RFC 7638 SHA-256 thumbprint of an EC JWK
// (base64url, 43 chars). Kept in parity with the server's tang package.
func jwkThumbprint(k *clevisJWK) (string, error) {
	if k.Kty != "EC" || k.Crv == "" || k.X == "" || k.Y == "" {
		return "", errors.New("luks: thumbprint requires an EC key with crv, x and y")
	}
	// RFC 7638 §3.2: required members only, lexicographic order, no spaces.
	canonical, err := json.Marshal(struct {
		Crv string `json:"crv"`
		Kty string `json:"kty"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}{k.Crv, k.Kty, k.X, k.Y})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}
