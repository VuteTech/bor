// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package tang

import (
	"encoding/json"
	"math/big"
	"testing"
)

func TestBuildAdvertisementVerifies(t *testing.T) {
	sig, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	exc, err := GenerateExchangeKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := BuildAdvertisement(sig, &exc.Public)
	if err != nil {
		t.Fatal(err)
	}
	adv, err := ParseAdvertisement(raw)
	if err != nil {
		t.Fatalf("own advertisement does not parse: %v", err)
	}
	sigThp, _ := Thumbprint(&sig.Public)
	excThp, _ := Thumbprint(&exc.Public)
	if len(adv.VerifiedBy) != 1 || adv.VerifiedBy[0] != sigThp {
		t.Errorf("verified by %v, want %s", adv.VerifiedBy, sigThp)
	}
	if _, ok := adv.ExchangeKeys[excThp]; !ok || len(adv.ExchangeKeys) != 1 {
		t.Errorf("exchange keys = %v, want exactly %s", adv.ExchangeKeys, excThp)
	}

	// Signing key only: verifiable, nothing to bind to.
	raw, err = BuildAdvertisement(sig)
	if err != nil {
		t.Fatal(err)
	}
	adv, err = ParseAdvertisement(raw)
	if err != nil {
		t.Fatalf("signing-only advertisement: %v", err)
	}
	if len(adv.ExchangeKeys) != 0 {
		t.Errorf("signing-only advertisement carries exchange keys: %v", adv.ExchangeKeys)
	}
}

// The exchange commutes: the server's product of the client's point equals
// the client's product of the server's public key.
func TestRecover(t *testing.T) {
	server, err := GenerateExchangeKey()
	if err != nil {
		t.Fatal(err)
	}
	client, err := GenerateExchangeKey()
	if err != nil {
		t.Fatal(err)
	}
	req, _ := json.Marshal(client.Public)
	raw, err := Recover(server.D, req)
	if err != nil {
		t.Fatal(err)
	}
	var got JWK
	if err = json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Alg != "ECMR" || got.Crv != "P-521" || len(got.KeyOps) != 1 || got.KeyOps[0] != "deriveKey" {
		t.Errorf("reply = %+v", got)
	}
	// The client's side: its scalar times the server's public key.
	req, _ = json.Marshal(JWK{Kty: "EC", Crv: "P-521", X: server.Public.X, Y: server.Public.Y, Alg: "ECMR"})
	raw, err = Recover(client.D, req)
	if err != nil {
		t.Fatal(err)
	}
	var want JWK
	if err = json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if got.X != want.X || got.Y != want.Y || got.X == "" {
		t.Error("the exchange does not commute")
	}
}

func TestRecoverRejects(t *testing.T) {
	server, _ := GenerateExchangeKey()
	good, _ := GenerateExchangeKey()
	offCurve := good.Public
	offCurve.Y = b64(pad(big.NewInt(5)))
	wrongAlg := good.Public
	wrongAlg.Alg = "ES512"
	p256 := JWK{Kty: "EC", Crv: "P-256", X: good.Public.X, Y: good.Public.Y, Alg: "ECMR"}
	tests := map[string]any{
		"not JSON":        "{",
		"off the curve":   offCurve,
		"wrong algorithm": wrongAlg,
		"wrong curve":     p256,
		"no coordinates":  JWK{Kty: "EC", Crv: "P-521", Alg: "ECMR"},
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			var body []byte
			if s, ok := in.(string); ok {
				body = []byte(s)
			} else {
				body, _ = json.Marshal(in)
			}
			if _, err := Recover(server.D, body); err == nil {
				t.Error("accepted")
			}
		})
	}
}
