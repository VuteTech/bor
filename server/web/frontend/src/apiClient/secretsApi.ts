// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// The secrets manager of the shared platform. The API is write-only: a
// value can be set and replaced, and no call returns one.

export {
  createSecret,
  deleteSecret,
  fetchSecretBackendStatus,
  fetchSecrets,
  isSecretRef,
  replaceSecretValue,
  rewrapSecrets,
  secretBackendLabel,
  secretRef,
  secretRefId,
  secretRefPrefix,
  SECRET_KIND_LABELS,
  updateSecret,
} from "@vutetech/bor-platform-ui";
export type {
  CreateSecretRequest,
  Secret,
  SecretList,
  SecretUser,
  UpdateSecretRequest,
} from "@vutetech/bor-platform-ui";
