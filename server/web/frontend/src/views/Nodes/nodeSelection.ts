// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/** Text that must be typed to confirm a decommission. */
export interface DecommissionPrompt {
  /** What to type. Empty when the nodes are not known: nothing confirms then. */
  text: string;
  /** Whether typed confirms the decommission. */
  accepts: (typed: string) => boolean;
}

/**
 * The confirmation of a decommission: the name of the node for one node,
 * "Yes" for several. A node that is not in nodes has no name to type, and a
 * prompt without a text is never confirmed, an empty input included.
 */
export function decommissionPrompt(
  nodes: ReadonlyArray<{ id: string; name: string }>,
  targetIds: readonly string[],
): DecommissionPrompt {
  let text = "";
  if (targetIds.length === 1) {
    text = nodes.find((n) => n.id === targetIds[0])?.name ?? "";
  } else if (targetIds.length > 1 && targetIds.every((id) => nodes.some((n) => n.id === id))) {
    text = "Yes";
  }
  return { text, accepts: (typed) => text !== "" && typed === text };
}

/**
 * The selected ids that are among nodes. Bulk actions must not reach rows
 * that another page or filter has taken out of view. Returns selected itself
 * when nothing changes.
 */
export function visibleSelection(
  selected: Set<string>,
  nodes: ReadonlyArray<{ id: string }>,
): Set<string> {
  const visible = new Set(nodes.map((n) => n.id));
  const kept = new Set(Array.from(selected).filter((id) => visible.has(id)));
  return kept.size === selected.size ? selected : kept;
}
