// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * useUnsavedChangesGuard - the single "you have unsaved work" pattern.
 *
 * While `when` is true it intercepts every way of leaving the page:
 *   - in-app navigation (sidebar, links, Cancel/Back buttons, browser
 *     back/forward) is held and a confirmation dialog is shown;
 *   - closing or reloading the tab triggers the browser's own prompt.
 *
 * Render the returned `guardModal` once in the page. Call `allowLeave()` right
 * before a navigation that must not prompt (after a successful save or delete,
 * where the form state has not re-rendered as clean yet).
 */

import React, { useCallback, useEffect, useRef } from "react";
import { useBlocker } from "react-router";
import { ConfirmModal } from "./ConfirmModal";

interface UnsavedChangesGuardOptions {
  title?: string;
  body?: React.ReactNode;
  confirmLabel?: string;
}

interface UnsavedChangesGuard {
  /** The confirmation dialog; render it once. */
  guardModal: React.ReactNode;
  /** Let the navigation that follows through without a prompt. */
  allowLeave: () => void;
}

export function useUnsavedChangesGuard(
  when: boolean,
  {
    title = "Discard unsaved changes?",
    body = "You have unsaved changes. If you leave now, those changes will be lost.",
    confirmLabel = "Discard changes",
  }: UnsavedChangesGuardOptions = {},
): UnsavedChangesGuard {
  // Set by allowLeave(). It is never cleared: the navigation it lets through
  // unmounts the page that owns this guard.
  const bypassRef = useRef(false);

  const blocker = useBlocker(
    ({ currentLocation, nextLocation }) =>
      when && !bypassRef.current && currentLocation.pathname !== nextLocation.pathname,
  );

  // Tab close / reload.
  useEffect(() => {
    if (!when) return;
    const handler = (e: BeforeUnloadEvent) => {
      if (bypassRef.current) return;
      e.preventDefault();
    };
    window.addEventListener("beforeunload", handler);
    return () => window.removeEventListener("beforeunload", handler);
  }, [when]);

  const allowLeave = useCallback(() => {
    bypassRef.current = true;
  }, []);

  const guardModal = (
    <ConfirmModal
      isOpen={blocker.state === "blocked"}
      title={title}
      isDanger
      confirmLabel={confirmLabel}
      cancelLabel="Keep editing"
      onConfirm={() => blocker.proceed?.()}
      onCancel={() => blocker.reset?.()}
    >
      {body}
    </ConfirmModal>
  );

  return { guardModal, allowLeave };
}
