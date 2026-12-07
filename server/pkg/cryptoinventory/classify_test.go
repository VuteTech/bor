// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinventory

import "testing"

func TestClassify(t *testing.T) {
	cases := []struct{ usage, alg, param, want string }{
		{"key_establishment", "mlkem", "mlkem768x25519", StatusPQ},
		{"library", "firefox", "140", StatusPQ},
		{"library", "firefox", "128", StatusVulnerable},
		{"library", "chromium", "131", StatusPQ},
		{"library", "chromium", "130", StatusVulnerable},
		{"library", "chromium", "", StatusUnknown},
		{"protocol", "wifi-key-mgmt", "open", StatusLegacy},
		{"protocol", "wifi-key-mgmt", "wep", StatusLegacy},
		{"protocol", "wifi-key-mgmt", "wpa-psk", StatusVulnerable},
		{"protocol", "wifi-key-mgmt", "sae", StatusVulnerable},
		{"protocol", "wifi-key-mgmt", "wpa-eap-suite-b-192", StatusInterim},
		{"symmetric", "rc4", "", StatusLegacy},
		{"symmetric", "3des", "", StatusLegacy},
		{"key_establishment", "tls", "", StatusInfo},
		{"key_establishment", "unknown", "default proposals", StatusUnknown},
		{"key_establishment", "mlkem", "SecP384r1MLKEM1024", StatusPQ},
		{"key_establishment", "sntrup", "sntrup761x25519", StatusPQ},
		{"signature", "mldsa", "ML-DSA-87+Ed448", StatusPQ},
		{"key_establishment", "ecdh", "P-384", StatusInterim},
		{"key_establishment", "ecdh", "P-521", StatusInterim},
		{"key_establishment", "ecdh", "P-256", StatusVulnerable},
		{"signature", "ecdsa", "brainpoolP256r1", StatusVulnerable},
		{"signature", "ecdsa", "", StatusUnknown},
		{"key_establishment", "x25519", "X25519", StatusVulnerable},
		{"signature", "ed25519", "Ed25519", StatusVulnerable},
		{"signature", "rsa", "4096", StatusInterim},
		{"signature", "rsa", "3072", StatusInterim},
		{"signature", "rsa", "2048", StatusVulnerable},
		{"signature", "rsa", "1024", StatusLegacy},
		{"signature", "rsa", "", StatusUnknown},
		{"key_establishment", "dh", "4096", StatusInterim},
		{"key_establishment", "dh", "2048-sha1", StatusLegacy},
		{"key_establishment", "dh", "gex", StatusVulnerable},
		{"signature", "dsa", "1024", StatusLegacy},
		{"key_establishment", "extension", "kex-strict-s-v00", StatusInfo},
		{"signature", "unknown", "algorithm 99", StatusUnknown},
		{"library", "tls-library", "mlkem", StatusPQ},
		{"library", "tls-library", "classical", StatusVulnerable},
		{"library", "tls-library", "", StatusUnknown},
		{"policy", "crypto-policy", "DEFAULT", StatusVulnerable},
		{"policy", "crypto-policy", "DEFAULT:PQ", StatusPQ},
		{"policy", "crypto-policy", "FUTURE", StatusInterim},
		{"policy", "crypto-policy", "FIPS", StatusInterim},
		{"policy", "crypto-policy", "LEGACY", StatusLegacy},
		{"policy", "crypto-policy", "TEST-PQ", StatusPQ},
		{"policy", "crypto-policy", "DEFAULT:NO-PQ", StatusVulnerable},
		{"policy", "crypto-policy", "FUTURE:NO-PQ:NO-SHA1", StatusInterim},
		{"policy", "crypto-policy", "CUSTOM", StatusUnknown},
		{"protocol", "tls-min-version", "TLSv1.3", StatusInterim},
		{"protocol", "tls-min-version", "TLSv1.2", StatusInterim},
		{"protocol", "tls-min-version", "TLSv1", StatusLegacy},
		{"symmetric", "aes", "256", StatusPQ},
		{"symmetric", "aes", "128", StatusVulnerable},
		{"symmetric", "none", "", StatusLegacy},
		{"symmetric", "camellia", "256", StatusUnknown},
		{"kdf", "argon2id", "", StatusInfo},
		{"trust_anchor", "rsa", "2048", StatusInfo},
	}
	for _, tc := range cases {
		if got := Classify(tc.usage, tc.alg, tc.param); got != tc.want {
			t.Errorf("Classify(%s, %s, %s) = %s, want %s", tc.usage, tc.alg, tc.param, got, tc.want)
		}
	}
}
