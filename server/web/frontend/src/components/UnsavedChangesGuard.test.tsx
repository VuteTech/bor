// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { describe, expect, it } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createMemoryRouter, Route, RouterProvider, Routes, useNavigate } from "react-router";

import { useUnsavedChangesGuard } from "./UnsavedChangesGuard";

const Form: React.FC<{ dirty: boolean }> = ({ dirty }) => {
  const navigate = useNavigate();
  const { guardModal, allowLeave } = useUnsavedChangesGuard(dirty);
  return (
    <>
      <p>Form page</p>
      <button onClick={() => navigate("/other")}>Go elsewhere</button>
      <button
        onClick={() => {
          allowLeave();
          navigate("/other");
        }}
      >
        Save and leave
      </button>
      {guardModal}
    </>
  );
};

function renderForm(dirty: boolean) {
  const router = createMemoryRouter(
    [
      { path: "/form", element: <Form dirty={dirty} /> },
      { path: "/other", element: <p>Other page</p> },
    ],
    { initialEntries: ["/form"] },
  );
  render(<RouterProvider router={router} />);
}

describe("useUnsavedChangesGuard", () => {
  it("lets navigation through when there is nothing to lose", async () => {
    renderForm(false);
    await userEvent.click(screen.getByText("Go elsewhere"));
    expect(await screen.findByText("Other page")).toBeTruthy();
  });

  it("holds navigation and stays on the page when the user keeps editing", async () => {
    renderForm(true);
    await userEvent.click(screen.getByText("Go elsewhere"));
    expect(await screen.findByText("Discard unsaved changes?")).toBeTruthy();
    expect(screen.queryByText("Other page")).toBeNull();

    await userEvent.click(screen.getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByText("Discard unsaved changes?")).toBeNull());
    expect(screen.getByText("Form page")).toBeTruthy();
  });

  it("leaves once the user confirms discarding", async () => {
    renderForm(true);
    await userEvent.click(screen.getByText("Go elsewhere"));
    await userEvent.click(await screen.findByRole("button", { name: "Discard changes" }));
    expect(await screen.findByText("Other page")).toBeTruthy();
  });

  it("does not prompt after allowLeave()", async () => {
    renderForm(true);
    await userEvent.click(screen.getByText("Save and leave"));
    expect(await screen.findByText("Other page")).toBeTruthy();
  });

  // The app mounts one catch-all data route and declares its pages with
  // <Routes> underneath; the guard has to work in that arrangement.
  it("guards pages declared with <Routes> under a catch-all route", async () => {
    const router = createMemoryRouter(
      [
        {
          path: "*",
          element: (
            <Routes>
              <Route path="/form" element={<Form dirty />} />
              <Route path="/other" element={<p>Other page</p>} />
            </Routes>
          ),
        },
      ],
      { initialEntries: ["/form"] },
    );
    render(<RouterProvider router={router} />);
    await userEvent.click(screen.getByText("Go elsewhere"));
    expect(await screen.findByText("Discard unsaved changes?")).toBeTruthy();
    expect(screen.queryByText("Other page")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Discard changes" }));
    expect(await screen.findByText("Other page")).toBeTruthy();
  });
});
