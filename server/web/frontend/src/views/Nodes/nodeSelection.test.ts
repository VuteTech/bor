// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { describe, expect, it } from "vitest";

import { decommissionPrompt, visibleSelection } from "./nodeSelection";

const nodes = [
  { id: "1", name: "laptop-1" },
  { id: "2", name: "laptop-2" },
];

describe("decommissionPrompt", () => {
  it("asks for the name of a single node", () => {
    const prompt = decommissionPrompt(nodes, ["2"]);
    expect(prompt.text).toBe("laptop-2");
    expect(prompt.accepts("laptop-2")).toBe(true);
    expect(prompt.accepts("laptop-1")).toBe(false);
    expect(prompt.accepts("")).toBe(false);
  });

  it("asks for Yes for several nodes", () => {
    const prompt = decommissionPrompt(nodes, ["1", "2"]);
    expect(prompt.text).toBe("Yes");
    expect(prompt.accepts("Yes")).toBe(true);
    expect(prompt.accepts("")).toBe(false);
  });

  it("confirms nothing for a node that is not in view", () => {
    const prompt = decommissionPrompt(nodes, ["9"]);
    expect(prompt.text).toBe("");
    expect(prompt.accepts("")).toBe(false);
  });

  it("confirms nothing when some of several nodes are not in view", () => {
    expect(decommissionPrompt(nodes, ["1", "9"]).accepts("Yes")).toBe(false);
  });

  it("confirms nothing without nodes", () => {
    expect(decommissionPrompt(nodes, []).accepts("")).toBe(false);
  });
});

describe("visibleSelection", () => {
  it("drops the ids of rows that are not shown", () => {
    expect(Array.from(visibleSelection(new Set(["1", "9"]), nodes))).toEqual(["1"]);
  });

  it("keeps the same set when every id is shown", () => {
    const selected = new Set(["1", "2"]);
    expect(visibleSelection(selected, nodes)).toBe(selected);
  });
});
