// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"testing"

	"dev.vute.tech/Bor/platform/identity"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/escrow/escrowtest"
)

// The values below were written by the named releases. If this test fails,
// existing installations lose data: fix the code, never the values.
func TestReadStoredCredentials(t *testing.T) {
	// A secret that is not under the current protection is stored again
	// when there is a database; here it is only read.
	const root, totp = "upgrade-test-root", "JBSWY3DPEHPK3PXP"
	t.Setenv("BOR_MFA_SECRET", "")
	passphrase := NewMFAService(nil, nil, root)
	for release, stored := range map[string]string{
		"0.10.1": "x6GkbCxc54cxGR16cbmWfBCqizpCCAuY8rp8K/7xCxgGP7FM8nE18WIi0UE=",
		"0.11.0": "tqZzoJ66Ob/NCjUmCMNI8wK7PP0RCTdJGZHDpqSAjZ8xwL6zD2bY6NRvvxM=",
	} {
		row := &database.UserMFARow{UserID: "user-1", TOTPSecret: stored}
		if v, err := passphrase.OpenStoredTOTPSecret(t.Context(), row); err != nil || v != totp {
			t.Errorf("TOTP secret of %s: %q, %v", release, v, err)
		}
	}
	if v, err := NewMFAService(nil, nil, "another-root").OpenStoredTOTPSecret(t.Context(),
		&database.UserMFARow{UserID: "user-1", TOTPSecret: "tqZzoJ66Ob/NCjUmCMNI8wK7PP0RCTdJGZHDpqSAjZ8xwL6zD2bY6NRvvxM="}); err == nil {
		t.Errorf("a TOTP secret opened with another key: %q", v)
	}
	mfa := NewMFAService(nil, nil, root).WithKeyring(escrowtest.Keyring(t))
	row := &database.UserMFARow{UserID: "user-1", TOTPSecret: "kek1:file-1:1MJAXT2xpfjedxUn7NEs0ALgPbXVzy/e6UhT0RZh68W44XUNSOXCVGbWA+7eZ4khlChPzIIILKpJp7fX:" +
		"2QpssjiYDN9A5hEMhNF3NO6+E4Q9/AQRDDw0xG+nGUi6xjyFa8ZpVC8jLVI"}
	if v, err := mfa.OpenStoredTOTPSecret(t.Context(), row); err != nil || v != totp {
		t.Errorf("TOTP secret of 0.11.0 with a key-encryption key: %q, %v", v, err)
	}

	for release, stored := range map[string]string{
		"0.10.1": "$pbkdf2$sha256$600000$nsGekT2TmvQ6FdHW2KZRxw$oKMEBRtNJ+IdCmQs5bjYJgMVp06wO4jVV4cs+e27Tic",
		"0.11.0": "$pbkdf2$sha512$210000$PCVws3eMiE+V7LrmOiK39g$TT9FDWiBPPRR2tG4KuIO6SOIXTUJ2eIO+GU0tY08UeMyE1SL1WR0z4Tt3Fpx1/TdMLqwoHIqGAcrK8NltWK6Nw",
	} {
		if err := identity.VerifyStoredPassword(stored, "correct horse battery staple"); err != nil {
			t.Errorf("password of %s: %v", release, err)
		}
		if identity.VerifyStoredPassword(stored, "another password") == nil {
			t.Errorf("password of %s: a wrong one was accepted", release)
		}
	}

	for release, stored := range map[string]struct{ code, hash string }{
		"0.10.1": {"5CCEC6899B", "$2a$10$D1Fu39aB/Uut7x9mlryym.XI4Uq4KuG6UdjKAXW1dUoiRxeKymvFG"},
		"0.11.0": {"345332C041", "$2a$12$P4LuDpa5s6j8fYULrHmKR.Xvu0F15c/T3glPLGsdc353tkATdxI4m"},
	} {
		if !identity.VerifyStoredBackupCode(stored.code, stored.hash) {
			t.Errorf("recovery code of %s", release)
		}
	}
	if got := hashToken("bor-enrollment-token"); got != "c654c0cd7aadbc8afdbc2b4297314616585bf5133727692ed054afad349373c5" {
		t.Errorf("enrollment token: %s", got)
	}
}
