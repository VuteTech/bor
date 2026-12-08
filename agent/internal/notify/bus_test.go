// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package notify

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"reflect"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// busCall is one method call a fakeBus received.
type busCall struct {
	Dest   string
	Path   dbus.ObjectPath
	Method string
	Args   []any
}

// fakeBus is a session bus that records the calls and answers Notify
// with NextID.
type fakeBus struct {
	Calls  []busCall
	NextID uint32
	Err    error
	Closed bool
}

func (b *fakeBus) Object(dest string, path dbus.ObjectPath) dbus.BusObject {
	return &fakeObject{bus: b, dest: dest, path: path}
}

func (b *fakeBus) Close() error {
	b.Closed = true
	return nil
}

type fakeObject struct {
	bus  *fakeBus
	dest string
	path dbus.ObjectPath
}

func (o *fakeObject) CallWithContext(ctx context.Context, method string, _ dbus.Flags, args ...any) *dbus.Call {
	if _, ok := ctx.Deadline(); !ok {
		return &dbus.Call{Err: errors.New("call without a deadline")}
	}
	o.bus.Calls = append(o.bus.Calls, busCall{Dest: o.dest, Path: o.path, Method: method, Args: args})
	if o.bus.Err != nil {
		return &dbus.Call{Err: o.bus.Err}
	}
	if method == notificationsIface+".Notify" {
		return &dbus.Call{Body: []any{o.bus.NextID}}
	}
	return &dbus.Call{}
}

func (o *fakeObject) Call(method string, flags dbus.Flags, args ...any) *dbus.Call {
	return o.CallWithContext(context.Background(), method, flags, args...)
}

func (o *fakeObject) Go(string, dbus.Flags, chan *dbus.Call, ...any) *dbus.Call {
	return &dbus.Call{Err: errors.New("not supported")}
}

func (o *fakeObject) GoWithContext(context.Context, string, dbus.Flags, chan *dbus.Call, ...any) *dbus.Call {
	return &dbus.Call{Err: errors.New("not supported")}
}

func (o *fakeObject) AddMatchSignal(string, string, ...dbus.MatchOption) *dbus.Call {
	return &dbus.Call{Err: errors.New("not supported")}
}

func (o *fakeObject) RemoveMatchSignal(string, string, ...dbus.MatchOption) *dbus.Call {
	return &dbus.Call{Err: errors.New("not supported")}
}

func (o *fakeObject) GetProperty(string) (dbus.Variant, error) {
	return dbus.Variant{}, errors.New("not supported")
}
func (o *fakeObject) StoreProperty(string, any) error { return errors.New("not supported") }
func (o *fakeObject) SetProperty(string, any) error   { return errors.New("not supported") }
func (o *fakeObject) Destination() string             { return o.dest }
func (o *fakeObject) Path() dbus.ObjectPath           { return o.path }

// useBus makes openSessionBus answer with bus (or err) for the test.
func useBus(t *testing.T, bus *fakeBus, err error) {
	t.Helper()
	prev := openSessionBus
	openSessionBus = func(session) (sessionBus, error) {
		if err != nil {
			return nil, err
		}
		return bus, nil
	}
	t.Cleanup(func() { openSessionBus = prev })
}

func TestSend(t *testing.T) {
	tests := []struct {
		name string
		n    notification
	}{
		{"normal", notification{AppName: "Bor Policy Agent", Icon: "dialog-information", Summary: "Desktop Policies Updated", Body: "Restart Firefox", Urgency: urgencyNormal}},
		{"critical, replacing", notification{AppName: "Bor Session Access", Icon: "dialog-warning", Summary: "5 minutes left", Body: "Save your work", ReplacesID: 41, Urgency: urgencyCritical}},
		{"service default expiry", notification{AppName: "a", Summary: "s", Urgency: urgencyNormal, TimeoutMS: -1}},
		{"expiry in milliseconds", notification{AppName: "a", Summary: "s", Urgency: urgencyNormal, TimeoutMS: 15000}},
		// Text reaches the service as it is: nothing is parsed or quoted.
		{"text with quotes and options", notification{AppName: "a", Summary: "--help 'x'", Body: `<b>"1"</b>, [2] {3}`, Urgency: urgencyNormal}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bus := &fakeBus{NextID: 7}
			id, err := send(context.Background(), bus.Object(notificationsDest, notificationsPath), &tt.n)
			if err != nil || id != 7 {
				t.Fatalf("send = %d, %v; want 7", id, err)
			}
			if len(bus.Calls) != 1 {
				t.Fatalf("calls = %+v", bus.Calls)
			}
			c := bus.Calls[0]
			if c.Dest != "org.freedesktop.Notifications" || c.Path != "/org/freedesktop/Notifications" ||
				c.Method != "org.freedesktop.Notifications.Notify" {
				t.Errorf("call = %s %s %s", c.Dest, c.Path, c.Method)
			}
			want := []any{
				tt.n.AppName, tt.n.ReplacesID, tt.n.Icon, tt.n.Summary, tt.n.Body, []string{},
				map[string]dbus.Variant{"urgency": dbus.MakeVariant(tt.n.Urgency)}, tt.n.TimeoutMS,
			}
			if !reflect.DeepEqual(c.Args, want) {
				t.Errorf("args = %#v\nwant   %#v", c.Args, want)
			}
			// The arguments must marshal as the signature of Notify.
			if sig := dbus.SignatureOf(c.Args...).String(); sig != "susssasa{sv}i" {
				t.Errorf("signature = %s, want susssasa{sv}i", sig)
			}
		})
	}
}

func TestSendError(t *testing.T) {
	bus := &fakeBus{Err: errors.New("org.freedesktop.DBus.Error.ServiceUnknown")}
	id, err := send(context.Background(), bus.Object(notificationsDest, notificationsPath), &notification{Summary: "s"})
	if err == nil || id != 0 || !errors.Is(err, bus.Err) {
		t.Errorf("send = %d, %v; want the bus error", id, err)
	}
}

func TestSendAlert(t *testing.T) {
	tests := []struct {
		name        string
		target      AlertTarget
		wantApp     string
		wantUrgency byte
		wantTimeout int32
	}{
		{"defaults", AlertTarget{UID: 1000, Summary: "s", Body: "b"}, "Bor Session Access", urgencyNormal, 0},
		{"critical with its own sender", AlertTarget{UID: 1000, Summary: "s", Critical: true, AppName: "Bor Updates", ReplaceID: 9}, "Bor Updates", urgencyCritical, 0},
		{"expiry", AlertTarget{UID: 1000, Summary: "s", TimeoutMS: 8000}, "Bor Session Access", urgencyNormal, 8000},
		{"negative expiry is the service default", AlertTarget{UID: 1000, Summary: "s", TimeoutMS: -5}, "Bor Session Access", urgencyNormal, -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bus := &fakeBus{NextID: 12}
			useBus(t, bus, nil)
			id, err := SendAlert(&tt.target)
			if err != nil || id != 12 {
				t.Fatalf("SendAlert = %d, %v; want 12", id, err)
			}
			if len(bus.Calls) != 1 || !bus.Closed {
				t.Fatalf("calls = %+v, closed = %v", bus.Calls, bus.Closed)
			}
			args := bus.Calls[0].Args
			hints, _ := args[6].(map[string]dbus.Variant)
			if args[0] != tt.wantApp || args[1] != tt.target.ReplaceID || args[2] != "dialog-warning" ||
				args[3] != tt.target.Summary || args[4] != tt.target.Body ||
				hints["urgency"].Value() != tt.wantUrgency || args[7] != tt.wantTimeout {
				t.Errorf("args = %#v", args)
			}
		})
	}
}

func TestSendAlertBusError(t *testing.T) {
	useBus(t, nil, errors.New("session bus of alice: hello: closed"))
	if id, err := SendAlert(&AlertTarget{UID: 1000, Summary: "s"}); err == nil || id != 0 {
		t.Errorf("SendAlert = %d, %v; want an error", id, err)
	}
}

// Without systemd-stdio-bridge the agent falls back to commands instead
// of failing: connect reports no connection and no error.
func TestConnectWithoutBridge(t *testing.T) {
	useBus(t, nil, fmt.Errorf("session bus of alice: %w", &exec.Error{Name: "systemd-stdio-bridge", Err: exec.ErrNotFound}))
	bus, err := connect(session{UID: 1000})
	if bus != nil || err != nil {
		t.Errorf("connect = %v, %v; want no connection and no error", bus, err)
	}
}

func TestNotifierReplacesItsNotification(t *testing.T) {
	n := New()
	alice, bob := session{UID: 1000, User: "alice"}, session{UID: 1001, User: "bob"}

	bus := &fakeBus{NextID: 5}
	if err := n.sendNotification(bus, alice, "first"); err != nil {
		t.Fatal(err)
	}
	bus.NextID = 6
	if err := n.sendNotification(bus, alice, "second"); err != nil {
		t.Fatal(err)
	}
	if err := n.sendNotification(bus, bob, "other user"); err != nil {
		t.Fatal(err)
	}
	// A service that answers 0 must not make the agent forget the id.
	bus.NextID = 0
	if err := n.sendNotification(bus, alice, "third"); err != nil {
		t.Fatal(err)
	}
	if err := n.sendNotification(bus, alice, "fourth"); err != nil {
		t.Fatal(err)
	}

	var replaces []uint32
	for _, c := range bus.Calls {
		if c.Args[0] != "Bor Policy Agent" || c.Args[2] != "dialog-information" || c.Args[3] != "Desktop Policies Updated" || c.Args[7] != int32(0) {
			t.Errorf("args = %#v", c.Args)
		}
		replaces = append(replaces, c.Args[1].(uint32))
	}
	if want := []uint32{0, 5, 0, 6, 6}; !reflect.DeepEqual(replaces, want) {
		t.Errorf("replaced ids = %v, want %v", replaces, want)
	}
	if bus.Calls[1].Args[4] != "second" {
		t.Errorf("body = %v", bus.Calls[1].Args[4])
	}
}

func TestNotifierKeepsIDOnError(t *testing.T) {
	n := New()
	s := session{UID: 1000}
	bus := &fakeBus{NextID: 5}
	if err := n.sendNotification(bus, s, "ok"); err != nil {
		t.Fatal(err)
	}
	bus.Err = errors.New("no reply")
	if err := n.sendNotification(bus, s, "fails"); err == nil {
		t.Fatal("want an error")
	}
	bus.Err = nil
	if err := n.sendNotification(bus, s, "again"); err != nil {
		t.Fatal(err)
	}
	if got := bus.Calls[2].Args[1]; got != uint32(5) {
		t.Errorf("replaces id after a failure = %v, want 5", got)
	}
}

func TestReconfigureApps(t *testing.T) {
	kwin := busCall{Dest: "org.kde.KWin", Path: "/KWin", Method: "org.kde.KWin.reconfigure"}
	shell := busCall{Dest: "org.kde.plasmashell", Path: "/PlasmaShell", Method: "org.kde.PlasmaShell.refreshCurrentDesktop"}
	locker := busCall{Dest: "org.kde.screensaver", Path: "/ScreenSaver", Method: "org.kde.screensaver.configure"}
	tests := []struct {
		name  string
		files []string
		want  []busCall
	}{
		{"nothing relevant", []string{"konsolerc"}, nil},
		{"kwin", []string{"kwinrc"}, []busCall{kwin}},
		{"plasma is refreshed once", []string{"plasmarc", "kdeglobals", "plasma-org.kde.plasma.desktop-appletsrc"}, []busCall{shell}},
		{"screen locker", []string{"kscreenlockerrc"}, []busCall{locker}},
		{"all", []string{"kwinrc", "kdeglobals", "kscreenlockerrc"}, []busCall{kwin, shell, locker}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			changed := map[string]bool{}
			for _, f := range tt.files {
				changed[f] = true
			}
			bus := &fakeBus{}
			reconfigureApps(bus, session{UID: 1000}, changed)
			if !reflect.DeepEqual(bus.Calls, tt.want) {
				t.Errorf("calls = %+v, want %+v", bus.Calls, tt.want)
			}
		})
	}
}

func TestClampTimeout(t *testing.T) {
	for in, want := range map[int]int32{0: 0, 1500: 1500, -1: -1, -30: -1, int(time.Hour.Milliseconds()): 3600000, 1 << 40: 1<<31 - 1} {
		if got := clampTimeout(in); got != want {
			t.Errorf("clampTimeout(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestIsUnknownMethod(t *testing.T) {
	unknown := dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownMethod", Body: []any{"No such method"}}
	tests := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("closed"), false},
		{dbus.Error{Name: "org.freedesktop.DBus.Error.ServiceUnknown"}, false},
		{unknown, true},
		{fmt.Errorf("call: %w", unknown), true},
	}
	for _, tt := range tests {
		if got := isUnknownMethod(tt.err); got != tt.want {
			t.Errorf("isUnknownMethod(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}

func TestReconfigureAppsUnknownMethod(t *testing.T) {
	// A desktop without the method must not stop the other calls.
	bus := &fakeBus{Err: dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownMethod"}}
	reconfigureApps(bus, session{UID: 1000}, map[string]bool{"kwinrc": true, "kdeglobals": true, "kscreenlockerrc": true})
	if len(bus.Calls) != 3 {
		t.Errorf("calls = %d, want 3", len(bus.Calls))
	}
}
