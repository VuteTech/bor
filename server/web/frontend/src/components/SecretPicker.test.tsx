// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { SecretPicker } from "./SecretPicker";
import { createSecret, fetchSecrets } from "../apiClient/secretsApi";
import { invalidateSecretsCache } from "../apiClient/useSecrets";

vi.mock("../apiClient/permissions", () => ({ hasPermission: () => true }));
vi.mock("../apiClient/nodeGroupsApi", () => ({ fetchNodeGroups: vi.fn().mockResolvedValue([]) }));
vi.mock("./ToastHost", () => ({ useToast: () => ({ addToast: vi.fn() }) }));
vi.mock("../apiClient/secretsApi", async (orig) => ({
  ...(await orig<typeof import("../apiClient/secretsApi")>()),
  fetchSecrets: vi.fn(),
  createSecret: vi.fn(),
}));

const ID_A = "11111111-1111-4111-8111-111111111111";
const ID_B = "22222222-2222-4222-8222-222222222222";
const ID_NEW = "33333333-3333-4333-8333-333333333333";

const secret = (id: string, name: string, scoped = false) => ({ id, name, kind: "password", description: "", scoped });

const list = (canCreate: boolean, canCreateAll = canCreate) => ({
  secrets: [secret(ID_A, "Office Wi-Fi"), secret(ID_B, "VPN key", true)],
  backends: ["builtin"],
  default_backend: "builtin",
  kinds: ["password", "token"],
  can_create: canCreate,
  can_create_all: canCreateAll,
});

describe("SecretPicker", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    invalidateSecretsCache();
  });

  it("filters the secrets by what is typed and chooses one", async () => {
    vi.mocked(fetchSecrets).mockResolvedValue(list(false) as never);
    const onChoose = vi.fn();
    const user = userEvent.setup();
    render(<SecretPicker id="f" onChoose={onChoose} />);
    const input = screen.getByRole("combobox");
    await user.click(input);
    expect(await screen.findByRole("option", { name: /Office Wi-Fi/ })).toBeTruthy();
    await user.type(input, "vpn");
    expect(screen.queryByRole("option", { name: /Office Wi-Fi/ })).toBeNull();
    expect(screen.queryByRole("option", { name: "Create a new secret" })).toBeNull();
    await user.click(screen.getByRole("option", { name: /VPN key/ }));
    expect(onChoose).toHaveBeenCalledWith(`bor-secret:${ID_B}`);
  });

  it("creates a secret from the list and chooses it", async () => {
    vi.mocked(fetchSecrets).mockResolvedValue(list(true) as never);
    vi.mocked(createSecret).mockResolvedValue(secret(ID_NEW, "Printer") as never);
    const onChoose = vi.fn();
    const user = userEvent.setup();
    render(<SecretPicker id="f" onChoose={onChoose} />);
    const input = screen.getByRole("combobox");
    await user.click(input);
    // The entry stays when the filter matches nothing.
    await user.type(input, "zzz");
    await user.click(await screen.findByRole("option", { name: "Create a new secret" }));
    await screen.findByRole("dialog");
    await user.type(document.getElementById("secret-name") as HTMLInputElement, "Printer");
    await user.type(document.getElementById("secret-value") as HTMLInputElement, "hunter2");
    await user.click(screen.getByRole("button", { name: "Add secret" }));
    await waitFor(() => expect(onChoose).toHaveBeenCalledWith(`bor-secret:${ID_NEW}`));
    expect(createSecret).toHaveBeenCalledWith(expect.objectContaining({ name: "Printer", value: "hunter2", scoped: false }));
    // The focus moves with a delay; the test must not end before it did.
    await waitFor(() => expect(document.activeElement).toBe(document.getElementById("f")));
  });

  it("offers only secrets for all node groups when asked to", async () => {
    vi.mocked(fetchSecrets).mockResolvedValue(list(true, false) as never);
    const user = userEvent.setup();
    render(<SecretPicker id="f" allGroupsOnly onChoose={vi.fn()} />);
    await user.click(screen.getByRole("combobox"));
    expect(await screen.findByRole("option", { name: /Office Wi-Fi/ })).toBeTruthy();
    expect(screen.queryByRole("option", { name: /VPN key/ })).toBeNull();
    // The user may create secrets for some node groups only.
    expect(screen.queryByRole("option", { name: "Create a new secret" })).toBeNull();
  });
});
