// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { SecretModal, SecretModalMode } from "./SecretModal";
import { replaceSecretValue, Secret, updateSecret } from "../../apiClient/secretsApi";

vi.mock("../../apiClient/secretsApi", async (orig) => ({
  ...(await orig<typeof import("../../apiClient/secretsApi")>()),
  createSecret: vi.fn(),
  updateSecret: vi.fn(),
  replaceSecretValue: vi.fn(),
}));

const stored = (external = false) =>
  ({ id: "s1", name: "Office Wi-Fi", kind: "password", description: "", scoped: false, node_group_ids: [], external }) as unknown as Secret;

const open = (mode: SecretModalMode, initial: Secret | null, onSaved = vi.fn()) => {
  render(
    <SecretModal isOpen mode={mode} initial={initial} kinds={["password", "token"]} groups={[]} canCreateAll hasExternalStore={false} onSaved={onSaved} onClose={() => undefined} />,
  );
  return onSaved;
};

const valueInput = () => document.getElementById("secret-value") as HTMLInputElement;

describe("SecretModal", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(updateSecret).mockResolvedValue(stored());
    vi.mocked(replaceSecretValue).mockResolvedValue({ ...stored(), version: 2 });
  });

  it("shows the typed value on request and hides it again", async () => {
    const user = userEvent.setup();
    open("create", null);
    await user.type(valueInput(), "hunter2");
    expect(valueInput().type).toBe("password");
    await user.click(screen.getByRole("button", { name: "Show the value" }));
    expect(valueInput().type).toBe("text");
    await user.click(screen.getByRole("button", { name: "Hide the value" }));
    expect(valueInput().type).toBe("password");
  });

  it("keeps the value of an edited secret when none is typed", async () => {
    const user = userEvent.setup();
    const onSaved = open("edit", stored());
    // Nothing of the stored value is in the dialog.
    expect(valueInput().value).toBe("");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(updateSecret).toHaveBeenCalled();
    expect(replaceSecretValue).not.toHaveBeenCalled();
  });

  it("replaces the value of an edited secret when one is typed", async () => {
    const user = userEvent.setup();
    const onSaved = open("edit", stored());
    await user.type(valueInput(), "new-value");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledWith(expect.objectContaining({ version: 2 })));
    expect(replaceSecretValue).toHaveBeenCalledWith("s1", "new-value");
  });

  it("says so when the changes are saved and the value is not", async () => {
    vi.mocked(replaceSecretValue).mockRejectedValue(new Error("the store is sealed"));
    const user = userEvent.setup();
    const onSaved = open("edit", stored());
    await user.type(valueInput(), "new-value");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/changes were saved, but the value was not replaced: the store is sealed/)).toBeTruthy();
    expect(onSaved).not.toHaveBeenCalled();
  });

  it("offers no value for a secret kept in the external store", () => {
    open("edit", stored(true));
    expect(valueInput()).toBeNull();
  });
});
