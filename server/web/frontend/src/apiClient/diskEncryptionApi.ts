// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * Disk encryption API client - the fleet recovery-key directory, per-node
 * detail, reveal (step-up protected) and rotate, plus the Tang server
 * registry (Settings -> Tang servers) and the generic step-up endpoint.
 * See doc/policy-types/disk-encryption.md
 */

import { authHeaders } from "./authApi";
import { apiFetch } from "./apiFetch";

async function apiRequest<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await apiFetch(url, { credentials: "same-origin", ...init });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const b = await res.json();
      if (b.error) detail = b.error;
    } catch {
      /* swallow */
    }
    throw new Error(detail);
  }
  if (res.status === 204) return undefined as T;
  return res.json();
}

/* ── Volumes and recovery keys ── */

export type RecoveryKeyStatus =
  | "pending"
  | "active"
  | "superseded"
  | "retired"
  | "expired"
  | "destroyed";

export interface RecoveryKeyMeta {
  id: string;
  volume_id: string;
  status: RecoveryKeyStatus;
  reason: string;
  keyslot: number | null;
  keyslot_fingerprint?: string;
  created_at: string;
  confirmed_at: string | null;
  retired_at?: string | null;
  destroy_after?: string | null;
  reveal_count: number;
  last_revealed_at?: string | null;
  last_revealed_by?: string;
  released_at?: string | null;
}

/** One keyslot of the volume's last reported state (protojson camelCase). */
export interface LuksKeyslotState {
  index?: number;
  kind?: string;
  kdf?: string;
  fingerprint?: string;
  tpm2Pcrs?: number[];
  clevisPin?: string;
  clevisThreshold?: number;
  tangUrls?: string[];
  tangSigningThumbprints?: string[];
  borEscrowId?: string;
}

/**
 * Which automatic protectors a volume's reported keyslots carry. A Clevis
 * binding counts as TPM2 when its pin is tpm2 and as Tang otherwise. A
 * threshold binding over the TPM and Tang servers that needs at least two
 * of them is reported as combined instead: neither unlocks on its own.
 */
export function volumeProtectors(v: { state?: LuksVolumeState }): {
  tpm2: boolean;
  tang: boolean;
  combined: boolean;
} {
  let tpm2 = false;
  let tang = false;
  let combined = false;
  for (const k of v.state?.keyslots ?? []) {
    if (k.kind === "LUKS_KEYSLOT_KIND_TPM2") tpm2 = true;
    if (k.kind === "LUKS_KEYSLOT_KIND_CLEVIS") {
      const hasTpm = (k.tpm2Pcrs ?? []).length > 0;
      const hasTang = (k.tangUrls ?? []).length > 0;
      if (k.clevisPin === "tpm2") tpm2 = true;
      else if (k.clevisPin === "sss" && hasTpm && hasTang && (k.clevisThreshold ?? 0) >= 2) combined = true;
      else {
        tang = tang || hasTang || !hasTpm;
        tpm2 = tpm2 || hasTpm;
      }
    }
  }
  return { tpm2, tang, combined };
}

export interface LuksVolumeState {
  luksUuid?: string;
  mappingName?: string;
  mountpoints?: string[];
  isSystem?: boolean;
  luksVersion?: number;
  cipher?: string;
  volumeKeyBits?: number;
  keyslots?: LuksKeyslotState[];
  externallyManagedBy?: string;
  initramfsStatus?: string;
}

export interface LuksVolume {
  id: string;
  node_id: string | null;
  node_name: string;
  machine_id?: string;
  luks_uuid: string;
  mapping_name: string;
  mountpoints: string[];
  is_system: boolean;
  luks_version: number;
  cipher: string;
  volume_key_bits: number;
  state?: LuksVolumeState;
  rotation_requested_at: string | null;
  rotation_reason?: string;
  last_reported_at: string;
  orphaned_at?: string | null;
  created_at: string;
  active_key?: RecoveryKeyMeta;
  clone_suspected?: boolean;
  /** When the server last learned of a boot unlocked by hand. */
  manual_unlock_at?: string | null;
  /** At that boot only the Bor recovery key could be typed. */
  manual_unlock_recovery?: boolean;
}

/**
 * The recovery key was typed at the boot prompt and is still the active
 * one. Once a newer key is confirmed the finding is history.
 */
export function recoveryKeyTypedAtBoot(v: LuksVolume): boolean {
  if (!v.manual_unlock_recovery || !v.manual_unlock_at) return false;
  const confirmed = v.active_key?.confirmed_at;
  return !confirmed || new Date(confirmed).getTime() < new Date(v.manual_unlock_at).getTime();
}

export interface DiskEncryptionSummary {
  volumes: number;
  encrypted_nodes: number;
  unencrypted_mounts: number;
  escrowed_active: number;
  rotations_overdue: number;
  externally_managed: number;
  clone_suspects: number;
  escrow_configured: boolean;
  /** The server runs its own Tang responder, so a policy may select it. */
  tang_responder_enabled?: boolean;
  /** A second person has to approve every reveal. */
  reveal_approval_required?: boolean;
  pending_reveal_requests?: number;
}

export interface LuksVolumePage {
  items: LuksVolume[];
  total: number;
  page: number;
  per_page: number;
  total_pages: number;
}

export interface LuksVolumeDetail {
  volume: LuksVolume;
  keys: RecoveryKeyMeta[];
}

export interface NodeDiskEncryption {
  node_id: string;
  tpm2_present: boolean | null;
  secure_boot: string;
  initramfs_generator: string;
  systemd_version: string;
  cryptsetup_version: string;
  clevis_version: string;
  unencrypted_system_mounts: { mountpoint: string; source: string; fstype: string }[];
  reported_at: string;
}

export interface NodeDiskEncryptionDetail {
  platform: NodeDiskEncryption | null;
  volumes: LuksVolume[];
}

export async function fetchDiskEncryptionSummary(): Promise<DiskEncryptionSummary> {
  return apiRequest<DiskEncryptionSummary>("/api/v1/disk-encryption/summary", {
    headers: authHeaders(),
  });
}

export async function fetchLuksVolumes(params: {
  search?: string;
  nodeId?: string;
  page?: number;
  perPage?: number;
}): Promise<LuksVolumePage> {
  const q = new URLSearchParams();
  if (params.search) q.set("search", params.search);
  if (params.nodeId) q.set("node_id", params.nodeId);
  if (params.page) q.set("page", String(params.page));
  if (params.perPage) q.set("per_page", String(params.perPage));
  const res = await apiRequest<Partial<LuksVolumePage>>(
    `/api/v1/disk-encryption/volumes?${q.toString()}`,
    { headers: authHeaders() },
  );
  return {
    items: res.items ?? [],
    total: res.total ?? 0,
    page: res.page ?? 1,
    per_page: res.per_page ?? (params.perPage ?? 25),
    total_pages: res.total_pages ?? 0,
  };
}

export async function fetchLuksVolume(id: string): Promise<LuksVolumeDetail> {
  return apiRequest<LuksVolumeDetail>(
    `/api/v1/disk-encryption/volumes/${encodeURIComponent(id)}`,
    { headers: authHeaders() },
  );
}

export async function fetchNodeDiskEncryption(nodeId: string): Promise<NodeDiskEncryptionDetail> {
  const res = await apiRequest<Partial<NodeDiskEncryptionDetail>>(
    `/api/v1/disk-encryption/nodes/${encodeURIComponent(nodeId)}`,
    { headers: authHeaders() },
  );
  return { platform: res.platform ?? null, volumes: res.volumes ?? [] };
}

export interface RevealRecoveryKeyResponse {
  recovery_key: string;
  escrow_id: string;
  keyslot: number | null;
  created_at: string;
  rotation_pending: boolean;
  /** The key as a QR code (PNG data URI). */
  qr_image?: string;
  /** Who approved the reveal, when approval is required. */
  approved_by?: string;
}

/**
 * Reveals an escrowed recovery key. Requires a fresh single-use step-up
 * token (issueStepUp) on top of the disk_encryption:reveal permission; the
 * server audits every attempt.
 */
export async function revealRecoveryKey(
  volumeId: string,
  reason: string,
  stepUpToken: string,
  escrowId?: string,
): Promise<RevealRecoveryKeyResponse> {
  return apiRequest<RevealRecoveryKeyResponse>(
    `/api/v1/disk-encryption/volumes/${encodeURIComponent(volumeId)}/reveal`,
    {
      method: "POST",
      headers: { ...authHeaders(), "X-Bor-Step-Up": stepUpToken },
      body: JSON.stringify({ reason, escrow_id: escrowId || undefined }),
    },
  );
}

/* ── Reveal requests (approval by a second person) ── */

export type RevealRequestStatus = "pending" | "approved" | "denied" | "cancelled" | "expired" | "used";

export interface RevealRequest {
  id: string;
  volume_id: string;
  /** Empty: the active key. */
  escrow_id?: string;
  requester_name: string;
  reason: string;
  status: RevealRequestStatus;
  approver_name?: string;
  decision_note?: string;
  created_at: string;
  decided_at?: string | null;
  expires_at: string;
  node_name: string;
  mapping_name: string;
  luks_uuid: string;
  /** The signed-in user filed this request. */
  mine: boolean;
}

export interface RevealRequestList {
  items: RevealRequest[];
  approval_required: boolean;
}

export async function fetchRevealRequests(params: {
  open?: boolean;
  mine?: boolean;
  volumeId?: string;
}): Promise<RevealRequestList> {
  const q = new URLSearchParams();
  if (params.open) q.set("open", "1");
  if (params.mine) q.set("mine", "1");
  if (params.volumeId) q.set("volume_id", params.volumeId);
  const res = await apiRequest<Partial<RevealRequestList>>(
    `/api/v1/disk-encryption/reveal-requests?${q.toString()}`,
    { headers: authHeaders() },
  );
  return { items: res.items ?? [], approval_required: res.approval_required ?? false };
}

/** Asks a second person to approve revealing a volume's key. */
export async function requestReveal(volumeId: string, reason: string, escrowId?: string): Promise<RevealRequest> {
  return apiRequest<RevealRequest>("/api/v1/disk-encryption/reveal-requests", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ volume_id: volumeId, reason, escrow_id: escrowId || undefined }),
  });
}

/** The step-up purpose for approving another person's reveal request. */
export const STEP_UP_PURPOSE_APPROVE_REVEAL = "approve_reveal_request";

/**
 * Approves or denies a reveal request. Approving needs a step-up token for
 * STEP_UP_PURPOSE_APPROVE_REVEAL; denying does not.
 */
export async function decideRevealRequest(
  id: string,
  approve: boolean,
  stepUpToken?: string,
  note?: string,
): Promise<RevealRequest> {
  return apiRequest<RevealRequest>(
    `/api/v1/disk-encryption/reveal-requests/${encodeURIComponent(id)}/${approve ? "approve" : "deny"}`,
    {
      method: "POST",
      headers: { ...authHeaders(), ...(stepUpToken ? { "X-Bor-Step-Up": stepUpToken } : {}) },
      body: JSON.stringify({ note: note || undefined }),
    },
  );
}

export async function cancelRevealRequest(id: string): Promise<void> {
  await apiRequest<{ status: string }>(
    `/api/v1/disk-encryption/reveal-requests/${encodeURIComponent(id)}/cancel`,
    { method: "POST", headers: authHeaders(), body: "{}" },
  );
}

export async function rotateRecoveryKey(volumeId: string): Promise<void> {
  await apiRequest<{ status: string }>(
    `/api/v1/disk-encryption/volumes/${encodeURIComponent(volumeId)}/rotate`,
    { method: "POST", headers: authHeaders(), body: "{}" },
  );
}

/* ── Step-up re-authentication ── */

export const STEP_UP_PURPOSE_REVEAL = "reveal_recovery_key";

/**
 * Re-authenticates the current user for one privileged action and returns a
 * single-use token (5 minutes). A TOTP code is required when the user has
 * one enrolled, or when the server requires MFA for the purpose.
 */
export async function issueStepUp(
  purpose: string,
  password: string,
  totpCode?: string,
): Promise<{ token: string; expires_in: number }> {
  return apiRequest<{ token: string; expires_in: number }>("/api/v1/auth/step-up", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ purpose, password, totp_code: totpCode || undefined }),
  });
}

/**
 * Starts a security key re-authentication for purpose and returns the
 * WebAuthn request options for the browser.
 */
export async function beginStepUp(purpose: string): Promise<{ publicKey: unknown }> {
  return apiRequest<{ publicKey: unknown }>("/api/v1/auth/step-up/begin", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ purpose }),
  });
}

/**
 * Completes a security key re-authentication with the assertion the
 * browser produced for beginStepUp and returns a single-use token.
 */
export async function issueStepUpWithKey(
  purpose: string,
  assertion: unknown,
): Promise<{ token: string; expires_in: number }> {
  return apiRequest<{ token: string; expires_in: number }>("/api/v1/auth/step-up", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ purpose, assertion }),
  });
}

export interface StepUpMethod {
  /** "password": password (+ TOTP); "redirect": identity provider popup. */
  method: "password" | "redirect";
  url?: string;
  /** A registered security key or passkey may replace the password. */
  webauthn?: boolean;
  /** The user has an authenticator app enrolled; a code goes with the password. */
  totp?: boolean;
  /** The server demands a second factor for re-authentication. */
  mfa_required?: boolean;
}

/** Tells how the signed-in user re-authenticates for purpose. */
export async function getStepUpMethod(purpose: string): Promise<StepUpMethod> {
  return apiRequest<StepUpMethod>(`/api/v1/auth/step-up/method?purpose=${encodeURIComponent(purpose)}`, {
    headers: authHeaders(),
  });
}

/**
 * Collects the step-up token after a re-authentication at the identity
 * provider. Fails with the message "totp_required" when the user's TOTP
 * code is still needed; call again with it.
 */
export async function collectStepUp(totpCode?: string): Promise<{ token: string; expires_in: number }> {
  return apiRequest<{ token: string; expires_in: number }>("/api/v1/auth/step-up/collect", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ totp_code: totpCode || undefined }),
  });
}

/* ── Tang servers (Settings) ── */

export type TangCheckStatus = "never" | "ok" | "new_key" | "error";

export interface TangServer {
  id: string;
  name: string;
  url: string;
  /** Admin-confirmed thumbprints; [0] is the preferred signing key. */
  trusted_thumbprints: string[];
  /** What the server advertises now (may include unconfirmed keys). */
  advertised_thumbprints: string[];
  last_check_at: string | null;
  last_check_status: TangCheckStatus;
  last_check_error?: string;
  created_by?: string;
  created_at: string;
  updated_at: string;
  /** Bound volumes per signing thumbprint, from agent inventory reports. */
  bound_volumes?: Record<string, number>;
  /** Curves below P-384 among the keys of the last verified advertisement. */
  weak_curves?: string[];
}

export interface TangServerRequest {
  name: string;
  url: string;
  trusted_thumbprints: string[];
}

export async function fetchTangServers(): Promise<TangServer[]> {
  const res = await apiRequest<{ items?: TangServer[] }>("/api/v1/tang-servers", {
    headers: authHeaders(),
  });
  return res.items ?? [];
}

export async function createTangServer(req: TangServerRequest): Promise<TangServer> {
  return apiRequest<TangServer>("/api/v1/tang-servers", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

export async function updateTangServer(id: string, req: TangServerRequest): Promise<TangServer> {
  return apiRequest<TangServer>(`/api/v1/tang-servers/${encodeURIComponent(id)}`, {
    method: "PUT",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

export async function deleteTangServer(id: string): Promise<void> {
  await apiRequest<void>(`/api/v1/tang-servers/${encodeURIComponent(id)}`, {
    method: "DELETE",
    headers: authHeaders(),
  });
}

export interface TangProbeResponse {
  url: string;
  signing_thumbprints: string[];
  exchange_thumbprints: string[];
  /** Curves below P-384 among the advertised keys. */
  weak_curves?: string[];
}

/**
 * Fetches a Tang server's advertisement so the admin can compare the signing
 * thumbprints with `tang-show-keys` output on the Tang host before trusting
 * them (explicit, human-verified trust on first use).
 */
export async function probeTangServer(url: string): Promise<TangProbeResponse> {
  return apiRequest<TangProbeResponse>("/api/v1/tang-servers/probe", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ url }),
  });
}

export async function checkTangServer(id: string): Promise<TangServer> {
  return apiRequest<TangServer>(`/api/v1/tang-servers/${encodeURIComponent(id)}/check`, {
    method: "POST",
    headers: authHeaders(),
    body: "{}",
  });
}

/* ── Shared validation (mirrors server/internal/services/disk_encryption.go) ── */

/** RFC 7638 S256 thumbprint: 43 base64url characters. */
export const TANG_THUMBPRINT_RE = /^[A-Za-z0-9_-]{43}$/;

export function isValidTangThumbprint(thp: string): boolean {
  return TANG_THUMBPRINT_RE.test(thp);
}

export function isValidTangUrl(url: string): boolean {
  const lower = url.toLowerCase();
  return (
    (lower.startsWith("http://") || lower.startsWith("https://")) &&
    !/[\s"']/.test(url) &&
    url.length <= 2048
  );
}

/** A node's key at the server's own Tang responder. */
export interface NetworkUnlockKey {
  status: "active" | "disabled";
  thumbprint: string;
  disabled_at?: string;
  last_used_at?: string;
  use_count: number;
}

export interface NodeNetworkUnlock {
  responder_enabled: boolean;
  key: NetworkUnlockKey | null;
  /** When the node was marked as lost. */
  lost_at: string | null;
  /** Until when a restored node may enroll again into this record. */
  reenroll_until: string | null;
}

export async function fetchNodeNetworkUnlock(nodeId: string): Promise<NodeNetworkUnlock> {
  const res = await apiRequest<Partial<NodeNetworkUnlock>>(
    `/api/v1/nodes/${encodeURIComponent(nodeId)}/network-unlock`,
    { headers: authHeaders() },
  );
  return {
    responder_enabled: res.responder_enabled === true,
    key: res.key ?? null,
    lost_at: res.lost_at ?? null,
    reenroll_until: res.reenroll_until ?? null,
  };
}

/** Ends the node's network unlock and revokes its agent certificate. */
export async function markNodeLost(nodeId: string, reason: string): Promise<void> {
  await apiRequest<{ status: string }>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/mark-lost`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ reason }),
  });
}

/** Takes back "mark as lost": the key answers again and the machine may enroll again. */
export async function restoreLostNode(nodeId: string, reason: string): Promise<void> {
  await apiRequest<{ status: string }>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/restore-lost`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ reason }),
  });
}

/** The server's own Tang responder, for Settings -> Tang servers. */
export interface TangResponderStatus {
  enabled: boolean;
  url?: string;
  signing_thumbprint?: string;
  signing_key_since?: string;
  node_keys: number;
  disabled_node_keys: number;
}

export async function fetchTangResponder(): Promise<TangResponderStatus> {
  return apiRequest<TangResponderStatus>("/api/v1/tang-responder", { headers: authHeaders() });
}

/** Replaces the key that signs the responder's advertisements. */
export async function rotateTangResponderSigningKey(): Promise<void> {
  await apiRequest<{ signing_thumbprint: string }>("/api/v1/tang-responder/rotate-signing-key", {
    method: "POST",
    headers: authHeaders(),
    body: "{}",
  });
}
