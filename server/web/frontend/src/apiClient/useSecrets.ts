// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { useEffect, useState } from "react";

import { hasPermission } from "./permissions";
import { fetchSecrets, Secret } from "./secretsApi";

// One request serves every secret field of an editor.
let cache: Promise<Secret[]> | null = null;
const listeners = new Set<() => void>();

/** Makes the next use load the list again. */
export function invalidateSecretsCache(): void {
  cache = null;
  listeners.forEach((l) => l());
}

function load(): Promise<Secret[]> {
  if (!cache) {
    cache = fetchSecrets()
      .then((l) => l.secrets)
      .catch(() => {
        cache = null;
        return [];
      });
  }
  return cache;
}

/**
 * The secrets the user may choose from, without values. Empty for a
 * user who may not list secrets.
 */
export function useSecrets(): { secrets: Secret[]; canList: boolean } {
  const canList = hasPermission("secret:view");
  const [secrets, setSecrets] = useState<Secret[]>([]);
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
      if (live) setSecrets(s);
    });
    return () => {
      live = false;
    };
  }, [canList, tick]);

  return { secrets, canList };
}
