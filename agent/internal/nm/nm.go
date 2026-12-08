// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package nm is a small client for the NetworkManager D-Bus API: the
// connection profiles, the active connections and the checkpoints that
// roll a configuration change back on their own.
package nm

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/godbus/dbus/v5"
)

const (
	busName       = "org.freedesktop.NetworkManager"
	rootPath      = dbus.ObjectPath("/org/freedesktop/NetworkManager")
	settingsPath  = dbus.ObjectPath("/org/freedesktop/NetworkManager/Settings")
	ifaceNM       = "org.freedesktop.NetworkManager"
	ifaceSettings = "org.freedesktop.NetworkManager.Settings"
	ifaceConn     = "org.freedesktop.NetworkManager.Settings.Connection"
	ifaceActive   = "org.freedesktop.NetworkManager.Connection.Active"
	ifaceDevice   = "org.freedesktop.NetworkManager.Device"
)

// Flags of AddConnection2 and Update2.
const (
	flagToDisk = 0x1
)

// Checkpoint flags.
const (
	// CheckpointDeleteNewConnections removes, on rollback, the profiles
	// added after the checkpoint.
	CheckpointDeleteNewConnections = 0x02
)

// activeStateActivated is NM_ACTIVE_CONNECTION_STATE_ACTIVATED.
const activeStateActivated = 2

// ErrNotRunning is returned when NetworkManager is not on the bus.
var ErrNotRunning = errors.New("NetworkManager is not running")

// Settings is a connection profile as NetworkManager exchanges it:
// setting name -> property -> value.
type Settings map[string]map[string]dbus.Variant

// Profile describes a stored connection profile.
type Profile struct {
	Path     dbus.ObjectPath
	UUID     string
	ID       string
	Type     string
	Filename string
	Unsaved  bool
}

// Device is a network device NetworkManager knows.
type Device struct {
	Interface string
	Type      uint32
	State     uint32
	Managed   bool
}

// Active describes an active connection.
type Active struct {
	Path        dbus.ObjectPath
	Profile     dbus.ObjectPath
	UUID        string
	ID          string
	Type        string
	Activated   bool
	Default     bool
	Devices     []dbus.ObjectPath
	DeviceNames []string
}

// Client talks to NetworkManager on the system bus.
type Client struct {
	conn *dbus.Conn
}

// Connect opens a private system bus connection and checks that
// NetworkManager is there.
func Connect() (*Client, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, fmt.Errorf("connect to the system bus: %w", err)
	}
	var owned bool
	if err := conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, busName).Store(&owned); err != nil || !owned {
		_ = conn.Close()
		return nil, ErrNotRunning
	}
	return &Client{conn: conn}, nil
}

// Close closes the bus connection.
func (c *Client) Close() { _ = c.conn.Close() }

func (c *Client) root() dbus.BusObject     { return c.conn.Object(busName, rootPath) }
func (c *Client) settings() dbus.BusObject { return c.conn.Object(busName, settingsPath) }
func (c *Client) object(p dbus.ObjectPath) dbus.BusObject {
	return c.conn.Object(busName, p)
}

func (c *Client) prop(p dbus.ObjectPath, iface, name string, out any) error {
	v, err := c.object(p).GetProperty(iface + "." + name)
	if err != nil {
		return err
	}
	return v.Store(out)
}

// Version returns the NetworkManager version.
func (c *Client) Version() (string, error) {
	var v string
	err := c.prop(rootPath, ifaceNM, "Version", &v)
	return v, err
}

// Profiles lists every stored connection profile.
func (c *Client) Profiles() ([]Profile, error) {
	var paths []dbus.ObjectPath
	if err := c.settings().Call(ifaceSettings+".ListConnections", 0).Store(&paths); err != nil {
		return nil, fmt.Errorf("list connections: %w", err)
	}
	out := make([]Profile, 0, len(paths))
	for _, p := range paths {
		prof, err := c.Profile(p)
		if err != nil {
			continue // removed in the meantime
		}
		out = append(out, prof)
	}
	return out, nil
}

// Profile reads one profile's identity and where it is stored.
func (c *Client) Profile(p dbus.ObjectPath) (Profile, error) {
	prof := Profile{Path: p}
	s, err := c.GetSettings(p)
	if err != nil {
		return prof, err
	}
	conn := s["connection"]
	prof.UUID, _ = conn["uuid"].Value().(string)
	prof.ID, _ = conn["id"].Value().(string)
	prof.Type, _ = conn["type"].Value().(string)
	_ = c.prop(p, ifaceConn, "Filename", &prof.Filename)
	_ = c.prop(p, ifaceConn, "Unsaved", &prof.Unsaved)
	return prof, nil
}

// ByUUID finds a profile; ok is false when there is none.
func (c *Client) ByUUID(uuid string) (p dbus.ObjectPath, ok bool, err error) {
	err = c.settings().Call(ifaceSettings+".GetConnectionByUuid", 0, uuid).Store(&p)
	if err != nil {
		var derr dbus.Error
		if errors.As(err, &derr) && strings.Contains(derr.Name, "InvalidConnection") {
			return "", false, nil
		}
		return "", false, fmt.Errorf("look up connection %s: %w", uuid, err)
	}
	return p, true, nil
}

// GetSettings reads a profile without its secrets.
func (c *Client) GetSettings(p dbus.ObjectPath) (Settings, error) {
	var s Settings
	if err := c.object(p).Call(ifaceConn+".GetSettings", 0).Store(&s); err != nil {
		return nil, err
	}
	return s, nil
}

// Add stores a new profile on disk.
func (c *Client) Add(s Settings) (dbus.ObjectPath, error) {
	var p dbus.ObjectPath
	var result map[string]dbus.Variant
	err := c.settings().Call(ifaceSettings+".AddConnection2", 0, s, uint32(flagToDisk), map[string]dbus.Variant{}).Store(&p, &result)
	if err != nil {
		return "", fmt.Errorf("add connection: %w", err)
	}
	return p, nil
}

// Update replaces a profile, secrets included, and stores it on disk.
func (c *Client) Update(p dbus.ObjectPath, s Settings) error {
	var result map[string]dbus.Variant
	if err := c.object(p).Call(ifaceConn+".Update2", 0, s, uint32(flagToDisk), map[string]dbus.Variant{}).Store(&result); err != nil {
		return fmt.Errorf("update connection: %w", err)
	}
	return nil
}

// Delete removes a profile.
func (c *Client) Delete(p dbus.ObjectPath) error {
	if err := c.object(p).Call(ifaceConn+".Delete", 0).Err; err != nil {
		return fmt.Errorf("delete connection: %w", err)
	}
	return nil
}

// ActiveConnections lists the active connections; Default marks the
// ones that carry a default route.
func (c *Client) ActiveConnections() ([]Active, error) {
	var paths []dbus.ObjectPath
	if err := c.prop(rootPath, ifaceNM, "ActiveConnections", &paths); err != nil {
		return nil, fmt.Errorf("list active connections: %w", err)
	}
	out := make([]Active, 0, len(paths))
	for _, p := range paths {
		a := Active{Path: p}
		if err := c.prop(p, ifaceActive, "Connection", &a.Profile); err != nil {
			continue // gone in the meantime
		}
		_ = c.prop(p, ifaceActive, "Uuid", &a.UUID)
		_ = c.prop(p, ifaceActive, "Id", &a.ID)
		_ = c.prop(p, ifaceActive, "Type", &a.Type)
		var state uint32
		_ = c.prop(p, ifaceActive, "State", &state)
		a.Activated = state == activeStateActivated
		var def4, def6 bool
		_ = c.prop(p, ifaceActive, "Default", &def4)
		_ = c.prop(p, ifaceActive, "Default6", &def6)
		a.Default = def4 || def6
		_ = c.prop(p, ifaceActive, "Devices", &a.Devices)
		for _, d := range a.Devices {
			var name string
			if c.prop(d, ifaceDevice, "Interface", &name) == nil && name != "" {
				a.DeviceNames = append(a.DeviceNames, name)
			}
		}
		out = append(out, a)
	}
	return out, nil
}

// Activate brings a profile up on a device ("/" lets NetworkManager
// choose) and returns the active connection.
func (c *Client) Activate(profile, device dbus.ObjectPath) (dbus.ObjectPath, error) {
	if device == "" {
		device = "/"
	}
	var active dbus.ObjectPath
	err := c.root().Call(ifaceNM+".ActivateConnection", 0, profile, device, dbus.ObjectPath("/")).Store(&active)
	if err != nil {
		return "", fmt.Errorf("activate connection: %w", err)
	}
	return active, nil
}

// CheckpointCreate snapshots the configuration of all devices.
// NetworkManager rolls back to it by itself after timeoutSeconds unless
// the checkpoint is destroyed first.
func (c *Client) CheckpointCreate(timeoutSeconds, flags uint32) (dbus.ObjectPath, error) {
	var cp dbus.ObjectPath
	err := c.root().Call(ifaceNM+".CheckpointCreate", 0, []dbus.ObjectPath{}, timeoutSeconds, flags).Store(&cp)
	if err != nil {
		return "", fmt.Errorf("create checkpoint: %w", err)
	}
	return cp, nil
}

// CheckpointDestroy keeps the changes made since the checkpoint.
func (c *Client) CheckpointDestroy(cp dbus.ObjectPath) error {
	if err := c.root().Call(ifaceNM+".CheckpointDestroy", 0, cp).Err; err != nil {
		return fmt.Errorf("destroy checkpoint: %w", err)
	}
	return nil
}

// CheckpointRollback undoes the changes made since the checkpoint.
func (c *Client) CheckpointRollback(cp dbus.ObjectPath) error {
	var result map[string]uint32
	if err := c.root().Call(ifaceNM+".CheckpointRollback", 0, cp).Store(&result); err != nil {
		return fmt.Errorf("roll back checkpoint: %w", err)
	}
	return nil
}

// ReloadConfig makes NetworkManager read its configuration files again.
func (c *Client) ReloadConfig() error {
	// 0x01: NM_MANAGER_RELOAD_FLAG_CONF.
	if err := c.root().Call(ifaceNM+".Reload", 0, uint32(0x01)).Err; err != nil {
		return fmt.Errorf("reload configuration: %w", err)
	}
	return nil
}

// Devices lists the network devices.
func (c *Client) Devices() ([]Device, error) {
	var paths []dbus.ObjectPath
	if err := c.root().Call(busName+".GetDevices", 0).Store(&paths); err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	const iface = busName + ".Device"
	out := make([]Device, 0, len(paths))
	for _, p := range paths {
		var d Device
		if err := c.prop(p, iface, "Interface", &d.Interface); err != nil {
			continue
		}
		_ = c.prop(p, iface, "DeviceType", &d.Type)
		_ = c.prop(p, iface, "State", &d.State)
		_ = c.prop(p, iface, "Managed", &d.Managed)
		out = append(out, d)
	}
	return out, nil
}

// WatchProfiles calls changed whenever a connection profile is added,
// changed or removed, until ctx ends. It opens its own connection to
// the bus, so the signals do not mix with the calls of the client.
func WatchProfiles(ctx context.Context, changed func()) error {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	const settingsIface = busName + ".Settings"
	rules := []struct{ iface, member string }{
		{settingsIface + ".Connection", "Updated"},
		{settingsIface + ".Connection", "Removed"},
		{settingsIface, "NewConnection"},
	}
	for _, r := range rules {
		if err := conn.AddMatchSignal(dbus.WithMatchInterface(r.iface), dbus.WithMatchMember(r.member)); err != nil {
			_ = conn.Close()
			return err
		}
	}
	ch := make(chan *dbus.Signal, 32)
	conn.Signal(ch)
	go func() {
		defer func() { _ = conn.Close() }()
		for {
			select {
			case <-ctx.Done():
				return
			case sig, ok := <-ch:
				if !ok {
					return
				}
				if sig != nil {
					changed()
				}
			}
		}
	}()
	return nil
}
