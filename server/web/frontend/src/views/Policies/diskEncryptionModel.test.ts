// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { describe, expect, it } from "vitest";

import {
  parseDiskEncContent,
  serializeDiskEncContent,
  tangServerCount,
  validateDiskEncContent,
} from "./diskEncryptionModel";

const server = (n: number) => ({ url: `http://tang${n}.corp`, thumbprint: "A".repeat(43) });

describe("the Bor Tang responder in a disk encryption policy", () => {
  it("round-trips and counts as a server", () => {
    const c = parseDiskEncContent(JSON.stringify({ tang: { enabled: true, borResponder: true } }));
    expect(c.tang.borResponder).toBe(true);
    expect(tangServerCount(c)).toBe(1);
    expect(validateDiskEncContent(c)).toBeNull();
    const out = JSON.parse(serializeDiskEncContent(c));
    expect(out.tang.borResponder).toBe(true);
    expect(out.tang.threshold).toBeUndefined();
  });

  it("is left out of the document when not selected", () => {
    const c = parseDiskEncContent(JSON.stringify({ tang: { enabled: true, servers: [server(1)] } }));
    expect(c.tang.borResponder).toBe(false);
    expect(JSON.parse(serializeDiskEncContent(c)).tang.borResponder).toBeUndefined();
  });

  it("takes part in the threshold and in the server limit", () => {
    const two = parseDiskEncContent(
      JSON.stringify({ tang: { enabled: true, borResponder: true, threshold: 2, servers: [server(1)] } }),
    );
    expect(validateDiskEncContent(two)).toBeNull();
    expect(JSON.parse(serializeDiskEncContent(two)).tang.threshold).toBe(2);

    const five = parseDiskEncContent(
      JSON.stringify({
        tang: { enabled: true, borResponder: true, servers: [server(1), server(2), server(3), server(4)] },
      }),
    );
    expect(validateDiskEncContent(five)).toMatch(/At most 4/);
  });

  it("still needs a server when neither is chosen", () => {
    const c = parseDiskEncContent(JSON.stringify({ tang: { enabled: true } }));
    expect(validateDiskEncContent(c)).toMatch(/at least one server/);
  });
});

describe("advanced switches", () => {
  it("round-trip install missing tools and remove passphrases", () => {
    const c = parseDiskEncContent(
      JSON.stringify({
        recovery: { escrow: true },
        tpm2: { enabled: true },
        ensurePackages: true,
        passphraseMode: "PASSPHRASE_MODE_REMOVE",
      }),
    );
    expect(c.ensurePackages).toBe(true);
    expect(c.removePassphrases).toBe(true);
    expect(validateDiskEncContent(c)).toBeNull();
    const out = JSON.parse(serializeDiskEncContent(c));
    expect(out.ensurePackages).toBe(true);
    expect(out.passphraseMode).toBe("PASSPHRASE_MODE_REMOVE");
  });

  it("refuse to remove passphrases without escrow or a protector", () => {
    const noEscrow = parseDiskEncContent(
      JSON.stringify({ tpm2: { enabled: true }, passphraseMode: "PASSPHRASE_MODE_REMOVE" }),
    );
    expect(validateDiskEncContent(noEscrow)).toMatch(/escrowed recovery key/);
    const noProtector = parseDiskEncContent(
      JSON.stringify({ recovery: { escrow: true }, passphraseMode: "PASSPHRASE_MODE_REMOVE" }),
    );
    expect(validateDiskEncContent(noProtector)).toMatch(/TPM2 or the Tang/);
  });
});
