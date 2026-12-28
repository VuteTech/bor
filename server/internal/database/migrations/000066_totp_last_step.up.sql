-- SPDX-License-Identifier: AGPL-3.0-only
-- The time step of the last authenticator code that was accepted. A code
-- is valid for about a minute and a half; this makes it valid once.
ALTER TABLE user_mfa ADD COLUMN totp_last_step BIGINT NOT NULL DEFAULT 0;
