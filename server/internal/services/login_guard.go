// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"errors"
	"log"
	"strings"
	"time"
)

// ErrAccountLocked is returned for a sign-in to an account that is closed
// for a while after too many wrong passwords or codes.
var ErrAccountLocked = errors.New("too many failed sign-in attempts")

// maxAccountKeyLen bounds the stored account name: it is whatever was typed.
const maxAccountKeyLen = 256

// LoginAttemptStore keeps the failed sign-in attempts per account name.
type LoginAttemptStore interface {
	LockedUntil(ctx context.Context, account string) (time.Time, error)
	RecordFailure(ctx context.Context, account string, limit int, window, lock time.Duration) (time.Time, error)
	Reset(ctx context.Context, account string) error
}

// LoginGuard closes an account for a while after too many wrong passwords
// or codes. The limit per client address does not stop somebody who guesses
// from many addresses, and the authenticator code is asked before the
// password, so without this a six-digit code can be tried until it fits.
//
// An account that does not exist is counted like one that does: the answer
// must not tell them apart. A nil guard does nothing.
type LoginGuard struct {
	store  LoginAttemptStore
	limit  int
	window time.Duration
	// onLock is told when an account gets closed.
	onLock func(ctx context.Context, account string, until time.Time)
}

// NewLoginGuard returns a guard that closes an account for window after
// limit failures inside window. It returns nil, which switches the guard
// off, when limit or window is not positive.
func NewLoginGuard(store LoginAttemptStore, limit int, window time.Duration) *LoginGuard {
	if store == nil || limit <= 0 || window <= 0 {
		return nil
	}
	return &LoginGuard{store: store, limit: limit, window: window}
}

// OnLock sets the function that is told when an account gets closed.
func (g *LoginGuard) OnLock(fn func(ctx context.Context, account string, until time.Time)) *LoginGuard {
	if g != nil {
		g.onLock = fn
	}
	return g
}

func accountKey(username string) string {
	key := strings.ToLower(strings.TrimSpace(username))
	if len(key) > maxAccountKeyLen {
		key = key[:maxAccountKeyLen]
	}
	return key
}

// Check returns ErrAccountLocked while the account is closed. When the
// store cannot be read the sign-in goes on: the limit per client address
// still applies, and a database that is down fails the sign-in anyway.
func (g *LoginGuard) Check(ctx context.Context, username string) error {
	if g == nil {
		return nil
	}
	until, err := g.store.LockedUntil(ctx, accountKey(username))
	if err != nil {
		log.Printf("Sign-in lock not checked: %v", err)
		return nil
	}
	if !until.IsZero() {
		return ErrAccountLocked
	}
	return nil
}

// Failed counts a wrong password or code.
func (g *LoginGuard) Failed(ctx context.Context, username string) {
	if g == nil {
		return
	}
	key := accountKey(username)
	if key == "" {
		return
	}
	until, err := g.store.RecordFailure(ctx, key, g.limit, g.window, g.window)
	if err != nil {
		log.Printf("Failed sign-in not counted: %v", err)
		return
	}
	if !until.IsZero() && g.onLock != nil {
		g.onLock(ctx, key, until)
	}
}

// Succeeded forgets the failures of an account after a completed sign-in.
func (g *LoginGuard) Succeeded(ctx context.Context, username string) {
	if g == nil {
		return
	}
	if err := g.store.Reset(ctx, accountKey(username)); err != nil {
		log.Printf("Sign-in attempts not reset: %v", err)
	}
}
