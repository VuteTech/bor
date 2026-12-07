// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinventory

// ClassifyTLSGroup classifies a key exchange group as crypto/tls names
// it.
func ClassifyTLSGroup(group string) string {
	if group == "" {
		return StatusUnknown
	}
	alg, param := tlsGroup(group)
	return Classify("key_establishment", alg, param)
}
