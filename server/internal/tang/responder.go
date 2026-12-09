// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package tang

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// The responder side of the Tang protocol: key generation, the signed
// advertisement and the McCallum-Relyea recovery exchange, compatible with
// released Clevis. Tang uses P-521 for both key types.

// Key algorithms and operations as Tang advertises them.
const (
	algSign     = "ES512"
	algExchange = "ECMR"
	opVerify    = "verify"
	opDerive    = "deriveKey"
	curveName   = "P-521"
)

// p521Bytes is the length of a P-521 coordinate or scalar in JWKs.
const p521Bytes = 66

// ErrBadRecoveryRequest is returned for a recovery request that is not a
// valid P-521 ECMR public key.
var ErrBadRecoveryRequest = errors.New("tang: the recovery request is not a valid P-521 ECMR key")

// PrivateKey is a responder key pair: the public JWK and the private
// scalar (66 bytes, big endian). The scalar is stored wrapped and held in
// memory only while it is used.
type PrivateKey struct {
	Public JWK
	D      []byte
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func pad(n *big.Int) []byte { return n.FillBytes(make([]byte, p521Bytes)) }

// coordinates splits an uncompressed P-521 point (0x04 || X || Y).
func coordinates(point []byte) (x, y []byte, err error) {
	if len(point) != 1+2*p521Bytes || point[0] != 4 {
		return nil, nil, errors.New("tang: not an uncompressed P-521 point")
	}
	return point[1 : 1+p521Bytes], point[1+p521Bytes:], nil
}

func generate(alg, op string) (*PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("tang: generate key: %w", err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("tang: encode public key: %w", err)
	}
	x, y, err := coordinates(point)
	if err != nil {
		return nil, err
	}
	d, err := key.Bytes()
	if err != nil {
		return nil, fmt.Errorf("tang: encode private key: %w", err)
	}
	return &PrivateKey{
		Public: JWK{Kty: "EC", Crv: curveName, X: b64(x), Y: b64(y), Alg: alg, KeyOps: []string{op}},
		D:      d,
	}, nil
}

// GenerateSigningKey creates an ES512 key that signs advertisements.
func GenerateSigningKey() (*PrivateKey, error) { return generate(algSign, opVerify) }

// GenerateExchangeKey creates an ECMR key that answers recovery requests.
func GenerateExchangeKey() (*PrivateKey, error) { return generate(algExchange, opDerive) }

// BuildAdvertisement signs a key set made of the signing key and the given
// exchange keys, as a JWS in the general JSON serialization that Tang
// serves from /adv. Without exchange keys it advertises the signing key
// alone: a client can verify the server but cannot bind to it.
func BuildAdvertisement(signing *PrivateKey, exchange ...*JWK) ([]byte, error) {
	keys := []*JWK{&signing.Public}
	keys = append(keys, exchange...)
	payload, err := json.Marshal(struct {
		Keys []*JWK `json:"keys"`
	}{keys})
	if err != nil {
		return nil, err
	}
	protected := []byte(`{"alg":"ES512","cty":"jwk-set+json"}`)
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P521(), signing.D)
	if err != nil {
		return nil, fmt.Errorf("tang: signing key: %w", err)
	}
	input := b64(protected) + "." + b64(payload)
	digest := sha512.Sum512([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, fmt.Errorf("tang: sign advertisement: %w", err)
	}
	// JWS ECDSA signatures are the raw r || s, each padded to the curve size.
	sig := append(pad(r), pad(s)...)
	return json.Marshal(jws{
		Payload:    b64(payload),
		Signatures: []jwsSignature{{Protected: b64(protected), Signature: b64(sig)}},
	})
}

// Recover answers a recovery request: it multiplies the client's point by
// the exchange key's private scalar and returns the product as a JWK. The
// client blinds its point, so neither the request nor the reply reveals
// the key it unlocks.
func Recover(d, request []byte) ([]byte, error) {
	var req JWK
	if err := json.Unmarshal(request, &req); err != nil {
		return nil, ErrBadRecoveryRequest
	}
	if req.Kty != "EC" || req.Crv != curveName || req.Alg != algExchange {
		return nil, ErrBadRecoveryRequest
	}
	// publicKey rejects points that are not on the curve, which also rules
	// out the point at infinity.
	pub, err := publicKey(&req)
	if err != nil {
		return nil, ErrBadRecoveryRequest
	}
	point, err := pub.Bytes()
	if err != nil {
		return nil, ErrBadRecoveryRequest
	}
	px, py, err := coordinates(point)
	if err != nil {
		return nil, ErrBadRecoveryRequest
	}
	// ECMR needs both coordinates of the product; crypto/ecdh returns only
	// x. ScalarMult is deprecated for new designs but is the constant-time
	// nistec implementation.
	x, y := elliptic.P521().ScalarMult(new(big.Int).SetBytes(px), new(big.Int).SetBytes(py), d) //nolint:staticcheck // SA1019: full point multiplication is what the protocol needs
	if x.Sign() == 0 && y.Sign() == 0 {
		return nil, ErrBadRecoveryRequest
	}
	return json.Marshal(JWK{Kty: "EC", Crv: curveName, X: b64(pad(x)), Y: b64(pad(y)), Alg: algExchange, KeyOps: []string{opDerive}})
}
