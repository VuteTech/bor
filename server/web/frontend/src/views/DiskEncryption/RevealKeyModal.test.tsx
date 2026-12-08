// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { startAuthentication } from "@simplewebauthn/browser";

import { RevealKeyModal } from "./RevealKeyModal";
import {
  beginStepUp,
  getStepUpMethod,
  issueStepUp,
  issueStepUpWithKey,
  revealRecoveryKey,
  type LuksVolume,
} from "../../apiClient/diskEncryptionApi";

vi.mock("@simplewebauthn/browser", () => ({ startAuthentication: vi.fn() }));
vi.mock("../../apiClient/diskEncryptionApi", () => ({
  STEP_UP_PURPOSE_REVEAL: "reveal_recovery_key",
  beginStepUp: vi.fn(),
  collectStepUp: vi.fn(),
  getStepUpMethod: vi.fn(),
  issueStepUp: vi.fn(),
  issueStepUpWithKey: vi.fn(),
  revealRecoveryKey: vi.fn(),
}));

const methodMock = vi.mocked(getStepUpMethod);
const beginMock = vi.mocked(beginStepUp);
const keyIssueMock = vi.mocked(issueStepUpWithKey);
const passwordIssueMock = vi.mocked(issueStepUp);
const revealMock = vi.mocked(revealRecoveryKey);
const browserMock = vi.mocked(startAuthentication);

const volume = { id: "v1", node_name: "laptop-7", mapping_name: "luks-root", luks_uuid: "uuid-1" } as LuksVolume;
const revealed = { recovery_key: "aaaa-bbbb", escrow_id: "0123456789", keyslot: 1, created_at: "", rotation_pending: false };

const KEY_BUTTON = "Confirm with security key and reveal";

const open = async (webauthn: boolean) => {
  methodMock.mockResolvedValue({ method: "password", webauthn });
  render(<RevealKeyModal volume={volume} onClose={() => {}} />);
  await waitFor(() => expect(methodMock).toHaveBeenCalled());
  await userEvent.type(screen.getByRole("textbox", { name: "Reason for revealing the recovery key" }), "TICKET-1");
};

describe("RevealKeyModal", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    revealMock.mockResolvedValue(revealed);
  });

  it("reveals with a security key when the account has one", async () => {
    beginMock.mockResolvedValue({ publicKey: { challenge: "c" } });
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    browserMock.mockResolvedValue({ id: "cred" } as any);
    keyIssueMock.mockResolvedValue({ token: "tok", expires_in: 300 });
    await open(true);

    expect(screen.queryByLabelText("Password for re-authentication")).toBeNull();
    await userEvent.click(await screen.findByRole("button", { name: KEY_BUTTON }));

    await screen.findByText("aaaa-bbbb");
    expect(beginMock).toHaveBeenCalledWith("reveal_recovery_key");
    expect(browserMock).toHaveBeenCalledWith({ optionsJSON: { challenge: "c" } });
    expect(keyIssueMock).toHaveBeenCalledWith("reveal_recovery_key", { id: "cred" });
    expect(revealMock).toHaveBeenCalledWith("v1", "TICKET-1", "tok", undefined);
    expect(passwordIssueMock).not.toHaveBeenCalled();
    expect(screen.queryByRole("img", { name: "Recovery key as a QR code" })).toBeNull();
  });

  it("shows the key as a QR code when the server sends one", async () => {
    passwordIssueMock.mockResolvedValue({ token: "tok", expires_in: 300 });
    revealMock.mockResolvedValue({ ...revealed, qr_image: "data:image/png;base64,AAAA" });
    await open(false);

    await userEvent.type(screen.getByLabelText("Password for re-authentication"), "secret");
    await userEvent.click(screen.getByRole("button", { name: "Reveal key" }));

    const img = await screen.findByRole("img", { name: "Recovery key as a QR code" });
    expect(img.getAttribute("src")).toBe("data:image/png;base64,AAAA");
  });

  it("falls back to the password on request", async () => {
    passwordIssueMock.mockResolvedValue({ token: "tok", expires_in: 300 });
    await open(true);

    await userEvent.click(await screen.findByRole("button", { name: "Use your password instead" }));
    await userEvent.type(screen.getByLabelText("Password for re-authentication"), "secret");
    await userEvent.type(screen.getByRole("textbox", { name: "TOTP code" }), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Reveal key" }));

    await screen.findByText("aaaa-bbbb");
    expect(passwordIssueMock).toHaveBeenCalledWith("reveal_recovery_key", "secret", "123456");
    expect(beginMock).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: KEY_BUTTON })).toBeNull();
  });

  it("reports a cancelled security key prompt and reveals nothing", async () => {
    beginMock.mockResolvedValue({ publicKey: {} });
    browserMock.mockRejectedValue(new Error("NotAllowedError"));
    await open(true);

    await userEvent.click(await screen.findByRole("button", { name: KEY_BUTTON }));

    await screen.findByText(/security key prompt was cancelled or timed out/);
    expect(keyIssueMock).not.toHaveBeenCalled();
    expect(revealMock).not.toHaveBeenCalled();
  });

  it("offers only the password without a security key", async () => {
    await open(false);

    expect(screen.getByLabelText("Password for re-authentication")).toBeTruthy();
    expect(screen.queryByRole("button", { name: KEY_BUTTON })).toBeNull();
    expect(screen.queryByRole("button", { name: "Use a security key instead" })).toBeNull();
  });
});
