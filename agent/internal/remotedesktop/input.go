// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package remotedesktop

import (
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

const (
	// The pointer buttons an operator can press, as Linux input codes.
	buttonFirst = 0x110 // BTN_LEFT
	buttonLast  = 0x114 // BTN_EXTRA
	// maxKeycode is the highest Linux key code (KEY_MAX).
	maxKeycode = 0x2ff
	// maxKeysym is the highest key symbol: a Unicode code point in the
	// range xkbcommon reserves for them.
	maxKeysym = 0x0110ffff
	// maxScrollSteps bounds one wheel event.
	maxScrollSteps = 10
	// maxHeld bounds how many keys can be down at once.
	maxHeld = 32
)

// ValidInput tells whether an input event is one an operator's keyboard
// or mouse can produce. Every hop checks: what arrives is not trusted.
func ValidInput(in *pb.RemoteDesktopInput) bool {
	switch e := in.GetEvent().(type) {
	case *pb.RemoteDesktopInput_Pointer:
		return e.Pointer.GetX() <= 0xffff && e.Pointer.GetY() <= 0xffff
	case *pb.RemoteDesktopInput_Button:
		return e.Button.GetButton() >= buttonFirst && e.Button.GetButton() <= buttonLast
	case *pb.RemoteDesktopInput_Scroll:
		dx, dy := e.Scroll.GetDx(), e.Scroll.GetDy()
		return (dx != 0 || dy != 0) && dx >= -maxScrollSteps && dx <= maxScrollSteps && dy >= -maxScrollSteps && dy <= maxScrollSteps
	case *pb.RemoteDesktopInput_Key:
		switch k := e.Key.GetKey().(type) {
		case *pb.RemoteDesktopKey_Keycode:
			return k.Keycode >= 1 && k.Keycode <= maxKeycode
		case *pb.RemoteDesktopKey_Keysym:
			return k.Keysym >= 0x20 && k.Keysym <= maxKeysym
		}
	}
	return false
}

// isRelease tells whether an event lets go of a key or a button. Those
// are never dropped: a key that stays down types on its own.
func isRelease(in *pb.RemoteDesktopInput) bool {
	switch e := in.GetEvent().(type) {
	case *pb.RemoteDesktopInput_Button:
		return !e.Button.GetDown()
	case *pb.RemoteDesktopInput_Key:
		return !e.Key.GetDown()
	}
	return false
}

// inputLimiter bounds how many input events per second travel on. It is
// a token bucket; not safe for concurrent use.
type inputLimiter struct {
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newInputLimiter(perSecond int) *inputLimiter {
	return &inputLimiter{rate: float64(perSecond), burst: float64(perSecond), tokens: float64(perSecond)}
}

// allow reports whether the event may pass now. Releases always pass.
func (l *inputLimiter) allow(in *pb.RemoteDesktopInput, now time.Time) bool {
	if !l.last.IsZero() {
		l.tokens = min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
	}
	l.last = now
	if isRelease(in) {
		l.tokens = max(0, l.tokens-1)
		return true
	}
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// inputState remembers what the operator holds down, so that it can be
// let go when the session ends.
type inputState struct {
	mu       sync.Mutex
	keycodes map[uint32]bool
	keysyms  map[uint32]bool
	buttons  map[uint32]bool
}

// hold records a press or a release and reports whether to pass it on:
// a release of something that is not down is not, and neither is a
// press beyond the bound.
func hold(set map[uint32]bool, code uint32, down bool) bool {
	if !down {
		if !set[code] {
			return false
		}
		delete(set, code)
		return true
	}
	if !set[code] && len(set) >= maxHeld {
		return false
	}
	set[code] = true
	return true
}

// ready makes the sets; the lock is held.
func (s *inputState) ready() {
	if s.keycodes == nil {
		s.keycodes, s.keysyms, s.buttons = map[uint32]bool{}, map[uint32]bool{}, map[uint32]bool{}
	}
}

func state(down bool) uint32 {
	if down {
		return 1
	}
	return 0
}

func (c *Cast) notify(method string, args ...any) {
	all := append([]any{c.session, map[string]dbus.Variant{}}, args...)
	// No answer is waited for: input must not queue behind the desktop.
	c.conn.Object(portalDest, portalPath).Call(portalRemote+"."+method, dbus.FlagNoReplyExpected, all...)
}

// Input hands one event of the operator to the desktop. scale is what
// one pixel of the picture is in pixels of the screen. Nothing happens
// in a cast without control.
func (c *Cast) Input(in *pb.RemoteDesktopInput, scale int) {
	if !c.Control || !ValidInput(in) {
		return
	}
	c.input.mu.Lock()
	defer c.input.mu.Unlock()
	c.input.ready()
	switch e := in.GetEvent().(type) {
	case *pb.RemoteDesktopInput_Pointer:
		c.notify("NotifyPointerMotionAbsolute", c.Node, float64(e.Pointer.GetX())*float64(scale), float64(e.Pointer.GetY())*float64(scale))
	case *pb.RemoteDesktopInput_Button:
		if hold(c.input.buttons, e.Button.GetButton(), e.Button.GetDown()) {
			c.notify("NotifyPointerButton", int32(e.Button.GetButton()), state(e.Button.GetDown())) //nolint:gosec // checked range
		}
	case *pb.RemoteDesktopInput_Scroll:
		if dy := e.Scroll.GetDy(); dy != 0 {
			c.notify("NotifyPointerAxisDiscrete", uint32(0), dy)
		}
		if dx := e.Scroll.GetDx(); dx != 0 {
			c.notify("NotifyPointerAxisDiscrete", uint32(1), dx)
		}
	case *pb.RemoteDesktopInput_Key:
		switch k := e.Key.GetKey().(type) {
		case *pb.RemoteDesktopKey_Keycode:
			if hold(c.input.keycodes, k.Keycode, e.Key.GetDown()) {
				c.notify("NotifyKeyboardKeycode", int32(k.Keycode), state(e.Key.GetDown())) //nolint:gosec // checked range
			}
		case *pb.RemoteDesktopKey_Keysym:
			if hold(c.input.keysyms, k.Keysym, e.Key.GetDown()) {
				c.notify("NotifyKeyboardKeysym", int32(k.Keysym), state(e.Key.GetDown())) //nolint:gosec // checked range
			}
		}
	}
}

// ReleaseAll lets go of every key and button the operator still holds.
func (c *Cast) ReleaseAll() {
	if !c.Control || c.conn == nil {
		return
	}
	c.input.mu.Lock()
	defer c.input.mu.Unlock()
	for code := range c.input.keysyms {
		c.notify("NotifyKeyboardKeysym", int32(code), uint32(0)) //nolint:gosec // checked range
	}
	for code := range c.input.keycodes {
		c.notify("NotifyKeyboardKeycode", int32(code), uint32(0)) //nolint:gosec // checked range
	}
	for code := range c.input.buttons {
		c.notify("NotifyPointerButton", int32(code), uint32(0)) //nolint:gosec // checked range
	}
	c.input.keysyms, c.input.keycodes, c.input.buttons = nil, nil, nil
}
