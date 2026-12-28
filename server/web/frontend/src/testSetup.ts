// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Runs before every test file: unmounts what a test rendered, so that the
// next test starts with an empty document.
import { afterEach } from "vitest";
import { cleanup } from "@testing-library/react";

import "./product";

afterEach(() => {
  cleanup();
});
