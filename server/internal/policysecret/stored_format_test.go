// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policysecret

import (
	"testing"

	"github.com/VuteTech/Bor/server/internal/escrow/escrowtest"
)

// The values below were written by the named releases. If this test fails,
// existing installations lose data: fix the code, never the values.
func TestOpenStoredPolicySecret(t *testing.T) {
	previous := current()
	SetSealer(escrowtest.Keyring(t))
	t.Cleanup(func() { SetSealer(previous) })
	const stored = "bor-sealed:v1:ZmlsZS0x.eEUqWul-gtcnLknd1_PyTqg2RThLXikU2N7ipQJ3Iw3ur081eL6H7kmPtYL0P_RMH2E7EC7ygv8pU9MF." +
		"sEYDPPHWrFhZPSp_mbFgTEfjzejz-rNc9y9Z9IO6ib_id_0sUi5LYTE"
	if v, err := open(stored); err != nil || v != "wifi-password" {
		t.Errorf("0.11.0: %q, %v", v, err)
	}
}
