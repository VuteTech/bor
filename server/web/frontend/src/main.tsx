// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import "@patternfly/patternfly/patternfly.css";
import "@vutetech/bor-platform-ui/theme.css";
import "./bor-theme.css";
import "./product";
import React from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router";
import { Shell } from "./Shell";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { ToastProvider } from "./components/ToastHost";
import { finishStepUpPopup } from "./utils/stepUpPopup";

const mountPoint = document.getElementById("app-root");
if (!mountPoint) {
  throw new Error("Could not locate #app-root element in the DOM");
}
// A step-up popup reports to its opener and closes instead of rendering.
if (!finishStepUpPopup()) {
  // A data router with one catch-all route: the Shell still declares the
  // pages with <Routes>, and the data router adds navigation blocking (the
  // unsaved-changes guard) on top.
  const router = createBrowserRouter([
    {
      path: "*",
      element: (
        <ErrorBoundary>
          <ToastProvider>
            <Shell />
          </ToastProvider>
        </ErrorBoundary>
      ),
    },
  ]);
  const reactRoot = createRoot(mountPoint);
  reactRoot.render(
    <React.StrictMode>
      <RouterProvider router={router} />
    </React.StrictMode>
  );
}
