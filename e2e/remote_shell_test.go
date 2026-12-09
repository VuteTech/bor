// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/VuteTech/Bor/e2e/harness"
)

// TestRemoteShell opens a terminal on a node the way the console does:
// the feature is off until it is switched on, a session needs a fresh
// re-authentication, and what is typed into the WebSocket runs as root
// on the node.
func TestRemoteShell(t *testing.T) {
	ctx := testCtx(t)
	agent, _ := newAgent(t, ctx, "shell", harness.AgentOptions{})
	node, err := stack.API.NodeByName(ctx, agent.Name)
	if err != nil {
		t.Fatalf("node: %v", err)
	}

	t.Run("off by default", func(t *testing.T) {
		st, serr := stack.API.RemoteShellStatus(ctx, node.ID)
		if serr != nil || st.Available || st.Code != "disabled" {
			t.Fatalf("status = %+v, %v; want disabled", st, serr)
		}
	})

	if err = stack.API.SetRemoteShell(ctx, true, "silent"); err != nil {
		t.Fatalf("switch on: %v", err)
	}
	t.Cleanup(func() { _ = stack.API.SetRemoteShell(context.Background(), false, "approval") })

	// The node reports its support with its first facts.
	deadline := time.Now().Add(time.Minute)
	for {
		st, serr := stack.API.RemoteShellStatus(ctx, node.ID)
		if serr == nil && st.Available {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the remote shell did not become available: %+v, %v", st, serr)
		}
		time.Sleep(time.Second)
	}

	t.Run("needs re-authentication", func(t *testing.T) {
		_, serr := stack.API.StartRemoteShell(ctx, node.ID, "end-to-end test", "")
		var apiErr *harness.APIError
		if !errors.As(serr, &apiErr) || apiErr.Status != http.StatusForbidden {
			t.Fatalf("start without step-up = %v, want 403", serr)
		}
	})

	t.Run("runs a command as root", func(t *testing.T) {
		token, serr := stack.API.StepUp(ctx, "remote_shell", stack.AdminPassword())
		if serr != nil {
			t.Fatalf("step-up: %v", serr)
		}
		session, serr := stack.API.StartRemoteShell(ctx, node.ID, "end-to-end test", token)
		if serr != nil {
			t.Fatalf("start: %v", serr)
		}
		// The token is spent.
		if _, rerr := stack.API.StartRemoteShell(ctx, node.ID, "end-to-end test", token); rerr == nil {
			t.Fatal("a step-up token opened two sessions")
		}

		conn, serr := stack.API.AttachRemoteShell(ctx, session.ID)
		if serr != nil {
			t.Fatalf("attach: %v", serr)
		}
		defer func() { _ = conn.CloseNow() }()
		conn.SetReadLimit(1 << 20)

		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		var output strings.Builder
		var typed, ended bool
		var endReason string
		for !ended {
			typ, data, rerr := conn.Read(rctx)
			if rerr != nil {
				t.Fatalf("read: %v (output so far: %q)", rerr, output.String())
			}
			if typ == websocket.MessageBinary {
				output.Write(data)
				continue
			}
			var ev struct {
				State  string `json:"state"`
				Reason string `json:"reason"`
			}
			if jerr := json.Unmarshal(data, &ev); jerr != nil {
				t.Fatalf("state event %q: %v", data, jerr)
			}
			switch ev.State {
			case "active":
				if !typed {
					typed = true
					if werr := conn.Write(rctx, websocket.MessageBinary, []byte("echo e2e-$(id -u)-$((6*7)); exit\n")); werr != nil {
						t.Fatalf("write: %v", werr)
					}
				}
			case "ended":
				ended, endReason = true, ev.Reason
			}
		}
		if !strings.Contains(output.String(), "e2e-0-42") {
			t.Errorf("the command's output is missing: %q", output.String())
		}
		if endReason != "shell_exited" {
			t.Errorf("end reason = %q, want shell_exited", endReason)
		}

		history, herr := stack.API.RemoteShellHistory(ctx, node.ID)
		if herr != nil || len(history) != 1 {
			t.Fatalf("history = %+v, %v; want one session", history, herr)
		}
		if h := history[0]; h.ID != session.ID || h.State != "ended" || h.EndReason != "shell_exited" || h.Reason != "end-to-end test" || h.Username != "admin" {
			t.Errorf("recorded session = %+v", h)
		}
		if log := agent.Log(ctx); !strings.Contains(log, "remote shell: session "+session.ID+" started") {
			t.Errorf("the agent did not log the session:\n%s", tail(log, 20))
		}
	})

	t.Run("switching it off refuses new sessions", func(t *testing.T) {
		if serr := stack.API.SetRemoteShell(ctx, false, "silent"); serr != nil {
			t.Fatalf("switch off: %v", serr)
		}
		token, serr := stack.API.StepUp(ctx, "remote_shell", stack.AdminPassword())
		if serr != nil {
			t.Fatalf("step-up: %v", serr)
		}
		_, serr = stack.API.StartRemoteShell(ctx, node.ID, "end-to-end test", token)
		var apiErr *harness.APIError
		if !errors.As(serr, &apiErr) || apiErr.Status != http.StatusConflict || !strings.Contains(apiErr.Body, `"disabled"`) {
			t.Fatalf("start while switched off = %v, want 409 disabled", serr)
		}
	})
}
