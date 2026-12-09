// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { useEffect, useState } from "react";

import { hasPermission } from "./permissions";
import { fetchSecrets, Secret, SecretList } from "./secretsApi";

// One request serves every secret field of an editor.
let cache: Promise<SecretList> | null = null;

const EMPTY: SecretList = { secrets: [], backends: [], default_backend: "builtin", kinds: [], can_create: false, can_create_all: false };
const listeners = new Set<() => void>();

/** Makes the next use load the list again. */
export function invalidateSecretsCache(): void {
  cache = null;
  listeners.forEach((l) => l());
}

function load(): Promise<SecretList> {
  if (!cache) {
    cache = fetchSecrets()
      .then((l) => ({ ...l, secrets: l.secrets ?? [] }))
      .catch(() => {
        cache = null;
        return EMPTY;
      });
  }
  return cache;
}

/**
 * The secrets the user may choose from, without values, and what the
 * user may do with secrets (list). Empty for a user who may not list
 * secrets.
 */
export function useSecrets(): { secrets: Secret[]; canList: boolean; list: SecretList } {
  const canList = hasPermission("secret:view");
  const [list, setList] = useState<SecretList>(EMPTY);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    const onChange = () => setTick((t) => t + 1);
    listeners.add(onChange);
    return () => {
      listeners.delete(onChange);
    };
  }, []);

  useEffect(() => {
    if (!canList) return;
    let live = true;
    void load().then((s) => {
      if (live) setList(s);
    });
    return () => {
      live = false;
    };
  }, [canList, tick]);

  return { secrets: list.secrets, canList, list };
}
