// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { StepUpModal } from "./StepUpModal";
import { collectStepUp, getStepUpMethod, issueStepUp } from "../apiClient/diskEncryptionApi";
import { reauthenticateInPopup } from "../utils/stepUpPopup";

vi.mock("../apiClient/diskEncryptionApi", () => ({
  beginStepUp: vi.fn(),
  collectStepUp: vi.fn(),
  getStepUpMethod: vi.fn(),
  issueStepUp: vi.fn(),
  issueStepUpWithKey: vi.fn(),
}));
vi.mock("@simplewebauthn/browser", () => ({ startAuthentication: vi.fn() }));
vi.mock("../utils/stepUpPopup", () => ({ reauthenticateInPopup: vi.fn() }));

vi.mock("../utils/stepUpPopup", () => ({ reauthenticateInPopup: vi.fn() }));

describe("StepUpModal", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getStepUpMethod).mockResolvedValue({ method: "password" } as never);
    vi.mocked(issueStepUp).mockResolvedValue({ token: "tok", expires_in: 300 } as never);
  });

  const open = (onConfirm: (t: string) => Promise<void>) =>
    render(
      <StepUpModal isOpen purpose="approve_reveal_request" title="Approve?" confirmLabel="Approve" onConfirm={onConfirm} onCancel={() => undefined}>
        <p>details</p>
      </StepUpModal>,
    );

  it("hands the token for the purpose to the action", async () => {
    const onConfirm = vi.fn().mockResolvedValue(undefined);
    const user = userEvent.setup();
    open(onConfirm);
    const button = await screen.findByRole("button", { name: "Approve" });
    await waitFor(() => expect(getStepUpMethod).toHaveBeenCalledWith("approve_reveal_request"));
    expect((button as HTMLButtonElement).disabled).toBe(true);
    await user.type(document.getElementById("step-up-password") as HTMLInputElement, "secret");
    await user.type(document.getElementById("step-up-totp") as HTMLInputElement, "123456");
    await user.click(button);
    await waitFor(() => expect(onConfirm).toHaveBeenCalledWith("tok"));
    expect(issueStepUp).toHaveBeenCalledWith("approve_reveal_request", "secret", "123456");
  });

  it("tells a user without a second factor to enroll one instead of asking for a code", async () => {
    vi.mocked(getStepUpMethod).mockResolvedValue({ method: "password", totp: false, mfa_required: true } as never);
    open(vi.fn());
    expect(await screen.findByText(/needs a second factor, and your account has none/)).toBeTruthy();
    expect(document.getElementById("step-up-totp")).toBeNull();
    expect(document.getElementById("step-up-password")).toBeNull();
    expect((screen.getByRole("button", { name: "Approve" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("asks for the password alone when no second factor is enrolled or required", async () => {
    vi.mocked(getStepUpMethod).mockResolvedValue({ method: "password", totp: false, mfa_required: false } as never);
    const onConfirm = vi.fn().mockResolvedValue(undefined);
    const user = userEvent.setup();
    open(onConfirm);
    await waitFor(() => expect(document.getElementById("step-up-password")).toBeTruthy());
    expect(document.getElementById("step-up-totp")).toBeNull();
    await user.type(document.getElementById("step-up-password") as HTMLInputElement, "secret");
    await user.click(screen.getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(onConfirm).toHaveBeenCalledWith("tok"));
    expect(issueStepUp).toHaveBeenCalledWith("approve_reveal_request", "secret", undefined);
  });

  it("shows a failed action in the dialog", async () => {
    const user = userEvent.setup();
    open(() => Promise.reject(new Error("you cannot approve your own request")));
    await screen.findByRole("button", { name: "Approve" });
    await user.type(document.getElementById("step-up-password") as HTMLInputElement, "secret");
    await user.click(screen.getByRole("button", { name: "Approve" }));
    expect(await screen.findByText(/cannot approve your own request/)).toBeTruthy();
  });

  it("does not ask to sign in again when the identity provider gives no second factor", async () => {
    vi.mocked(getStepUpMethod).mockResolvedValue({ method: "redirect", url: "/stepup" } as never);
    vi.mocked(reauthenticateInPopup).mockResolvedValue(undefined);
    vi.mocked(collectStepUp).mockRejectedValue(new Error("mfa_required"));
    const onConfirm = vi.fn();
    const user = userEvent.setup();
    open(onConfirm);
    await user.click(await screen.findByRole("button", { name: "Re-authenticate and approve" }));
    expect(await screen.findByText(/needs a second factor, and your account has none/)).toBeTruthy();
    expect((screen.getByRole("button", { name: /approve/i }) as HTMLButtonElement).disabled).toBe(true);
    expect(onConfirm).not.toHaveBeenCalled();
  });

  it("signs in again when the action failed after the re-authentication", async () => {
    vi.mocked(getStepUpMethod).mockResolvedValue({ method: "redirect", url: "/stepup" } as never);
    vi.mocked(reauthenticateInPopup).mockResolvedValue(undefined);
    vi.mocked(collectStepUp).mockResolvedValue({ token: "tok", expires_in: 300 });
    const onConfirm = vi.fn().mockRejectedValueOnce(new Error("the node is offline")).mockResolvedValue(undefined);
    const user = userEvent.setup();
    open(onConfirm);
    await user.click(await screen.findByRole("button", { name: "Re-authenticate and approve" }));
    expect(await screen.findByText(/the node is offline/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Re-authenticate and approve" }));
    await waitFor(() => expect(onConfirm).toHaveBeenCalledTimes(2));
    expect(reauthenticateInPopup).toHaveBeenCalledTimes(2);
  });
});
