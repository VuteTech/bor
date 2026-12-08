// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/VuteTech/Bor/agent/internal/nm"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// fakeNM is an in-memory NetworkManager. Profiles are written to files
// in a directory, as the keyfile plugin does.
type fakeNM struct {
	devices  []nm.Device
	dir      string
	next     int
	profiles map[dbus.ObjectPath]nm.Settings
	files    map[dbus.ObjectPath]string
	active   []nm.Active
	// checkpoint holds the profiles as they were at CheckpointCreate.
	checkpoint map[dbus.ObjectPath]nm.Settings
	calls      []string
	failAdd    error
	reloads    int
	// activateBreaks makes Activate leave the profile inactive.
	activateBreaks bool
	// autoActivate brings a new profile up as soon as it is added, as
	// NetworkManager does with a WireGuard profile.
	autoActivate bool
}

func newFakeNM(t *testing.T) *fakeNM {
	t.Helper()
	return &fakeNM{dir: t.TempDir(), profiles: map[dbus.ObjectPath]nm.Settings{}, files: map[dbus.ObjectPath]string{}}
}

func (f *fakeNM) write(p dbus.ObjectPath) {
	s := f.profiles[p]
	file := f.files[p]
	if file == "" {
		id, _ := s["connection"]["id"].Value().(string)
		file = filepath.Join(f.dir, id+".nmconnection")
		f.files[p] = file
	}
	_ = os.WriteFile(file, []byte(networkSettingsHash(s)), 0o600)
}

func (f *fakeNM) Version() (string, error) { return "1.54.0", nil }

func (f *fakeNM) Profiles() ([]nm.Profile, error) {
	var out []nm.Profile
	for p := range f.profiles {
		prof, _ := f.Profile(p)
		out = append(out, prof)
	}
	return out, nil
}

func (f *fakeNM) Profile(p dbus.ObjectPath) (nm.Profile, error) {
	s, ok := f.profiles[p]
	if !ok {
		return nm.Profile{}, errors.New("no such profile")
	}
	prof := nm.Profile{Path: p, Filename: f.files[p]}
	prof.UUID, _ = s["connection"]["uuid"].Value().(string)
	prof.ID, _ = s["connection"]["id"].Value().(string)
	prof.Type, _ = s["connection"]["type"].Value().(string)
	return prof, nil
}

func (f *fakeNM) ByUUID(uuid string) (dbus.ObjectPath, bool, error) {
	for p, s := range f.profiles {
		if u, _ := s["connection"]["uuid"].Value().(string); u == uuid {
			return p, true, nil
		}
	}
	return "", false, nil
}

func (f *fakeNM) Add(s nm.Settings) (dbus.ObjectPath, error) {
	if f.failAdd != nil {
		return "", f.failAdd
	}
	f.next++
	p := dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/NetworkManager/Settings/%d", f.next))
	f.profiles[p] = s
	f.write(p)
	f.calls = append(f.calls, "add")
	if f.autoActivate {
		uuid, _ := s["connection"]["uuid"].Value().(string)
		f.active = append(f.active, nm.Active{Path: "/active/9", Profile: p, UUID: uuid, Activated: true})
	}
	return p, nil
}

func (f *fakeNM) Update(p dbus.ObjectPath, s nm.Settings) error {
	f.profiles[p] = s
	f.write(p)
	f.calls = append(f.calls, "update")
	return nil
}

func (f *fakeNM) Delete(p dbus.ObjectPath) error {
	_ = os.Remove(f.files[p])
	delete(f.profiles, p)
	delete(f.files, p)
	f.calls = append(f.calls, "delete")
	return nil
}

func (f *fakeNM) ActiveConnections() ([]nm.Active, error) { return f.active, nil }

func (f *fakeNM) Activate(profile, _ dbus.ObjectPath) (dbus.ObjectPath, error) {
	f.calls = append(f.calls, "activate")
	if f.activateBreaks {
		for i := range f.active {
			if f.active[i].Profile == profile {
				f.active[i].Activated = false
			}
		}
	}
	return "/active/1", nil
}

func (f *fakeNM) CheckpointCreate(_, _ uint32) (dbus.ObjectPath, error) {
	f.checkpoint = map[dbus.ObjectPath]nm.Settings{}
	for p, s := range f.profiles {
		f.checkpoint[p] = s
	}
	f.calls = append(f.calls, "checkpoint")
	return "/checkpoint/1", nil
}

func (f *fakeNM) CheckpointDestroy(dbus.ObjectPath) error {
	f.checkpoint = nil
	f.calls = append(f.calls, "destroy")
	return nil
}

func (f *fakeNM) CheckpointRollback(dbus.ObjectPath) error {
	for p, s := range f.checkpoint {
		f.profiles[p] = s
		f.write(p)
	}
	// Profiles added after the checkpoint are removed again.
	for p := range f.profiles {
		if _, ok := f.checkpoint[p]; !ok {
			_ = os.Remove(f.files[p])
			delete(f.profiles, p)
			delete(f.files, p)
		}
	}
	for i := range f.active {
		f.active[i].Activated = true
	}
	f.checkpoint = nil
	f.calls = append(f.calls, "rollback")
	return nil
}

func (f *fakeNM) Devices() ([]nm.Device, error) { return f.devices, nil }

func (f *fakeNM) ReloadConfig() error { f.reloads++; return nil }

func (f *fakeNM) officePSK(t *testing.T) any {
	const name, section, key = "Office", "802-11-wireless-security", "psk"
	t.Helper()
	for _, s := range f.profiles {
		if id, _ := s["connection"]["id"].Value().(string); id == name {
			v, ok := s[section][key]
			if !ok {
				return nil
			}
			return v.Value()
		}
	}
	t.Fatalf("profile %q not found", name)
	return nil
}

func testNetworkDeps(t *testing.T, f *fakeNM) *NetworkDeps {
	t.Helper()
	dir := t.TempDir()
	deps := &NetworkDeps{
		Dir: filepath.Join(dir, "network"), ConfDropIn: filepath.Join(dir, "conf.d", "90-bor.conf"),
		StatePath: filepath.Join(dir, "state.json"), SuspendPath: filepath.Join(dir, "suspend.json"),
		NodeID: "node-1", Vars: map[string]string{"hostname": "pc1", "fqdn": "pc1.example.org", "node_id": "node-1", "machine_id": "abc"},
		Now: time.Now, Poll: time.Millisecond,
	}
	if f != nil {
		deps.Backend = f
	}
	return deps
}

func testCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test RADIUS CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func pskWifi(name, ssid, psk string) *pb.NetworkConnection {
	return &pb.NetworkConnection{
		Name: name, Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIFI,
		Wifi: &pb.NetworkWifi{Ssid: ssid, Security: pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_SAE, Psk: psk},
	}
}

func peapWifi() *pb.NetworkConnection {
	return &pb.NetworkConnection{
		Name: "Corp", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIFI,
		Wifi: &pb.NetworkWifi{Ssid: "Corp", Security: pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_WPA_EAP},
		Ieee8021X: &pb.Network8021X{
			Eap: pb.NetworkEapMethod_NETWORK_EAP_METHOD_PEAP, Phase2Auth: pb.NetworkPhase2Auth_NETWORK_PHASE2_AUTH_MSCHAPV2,
			Identity: "host/${fqdn}", CaNames: []string{"radius"}, DomainSuffixMatch: "radius.example.org",
			PasswordSource: pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_SAVED,
		},
	}
}

func TestBuildNetworkSettings(t *testing.T) {
	vars := map[string]string{"fqdn": "pc1.example.org"}
	tests := []struct {
		name    string
		conn    *pb.NetworkConnection
		caFile  string
		wantErr string
		check   func(t *testing.T, s nm.Settings)
	}{
		{
			name: "personal wifi",
			conn: pskWifi("Office", "Office WLAN", "correct horse"),
			check: func(t *testing.T, s nm.Settings) {
				if got := s["802-11-wireless-security"]["key-mgmt"].Value(); got != "sae" {
					t.Errorf("key-mgmt = %v", got)
				}
				if got := s["802-11-wireless-security"]["psk"].Value(); got != "correct horse" {
					t.Errorf("psk = %v", got)
				}
				if got := string(s["802-11-wireless"]["ssid"].Value().([]byte)); got != "Office WLAN" {
					t.Errorf("ssid = %q", got)
				}
				if _, ok := s["connection"]["autoconnect"]; ok {
					t.Error("autoconnect must be left at its default")
				}
			},
		},
		{
			name: "enterprise wifi expands the identity and points to the CA bundle",
			conn: peapWifi(), caFile: "/etc/bor/network/ca-x.pem",
			check: func(t *testing.T, s nm.Settings) {
				x := s["802-1x"]
				if got := x["identity"].Value(); got != "host/pc1.example.org" {
					t.Errorf("identity = %v", got)
				}
				if got := string(x["ca-cert"].Value().([]byte)); got != "file:///etc/bor/network/ca-x.pem\x00" {
					t.Errorf("ca-cert = %q", got)
				}
				if got := x["password-flags"].Value(); got != uint32(1) {
					t.Errorf("password-flags = %v", got)
				}
				if _, ok := x["password"]; ok {
					t.Error("a user-entered password must not be in the profile")
				}
			},
		},
		{
			name:    "enterprise wifi without server validation is refused",
			conn:    peapWifi(),
			wantErr: "does not validate",
		},
		{
			name: "wired with EAP-TLS",
			conn: &pb.NetworkConnection{
				Name: "Wired", Kind: pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_ETHERNET,
				Ieee8021X: &pb.Network8021X{
					Eap: pb.NetworkEapMethod_NETWORK_EAP_METHOD_TLS, Identity: "pc1", SystemCaCerts: true,
					DomainSuffixMatch: "radius.example.org",
					ClientCert:        "/etc/pki/host.crt", PrivateKey: "pkcs11:token=tpm;object=host",
					PrivateKeyPasswordSource: pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_NONE,
				},
				Ipv4: &pb.NetworkIpSettings{Dns: []string{"10.0.0.53"}, DnsSearch: []string{"example.org"}},
			},
			check: func(t *testing.T, s nm.Settings) {
				if got := s["connection"]["type"].Value(); got != "802-3-ethernet" {
					t.Errorf("type = %v", got)
				}
				if got := string(s["802-1x"]["private-key"].Value().([]byte)); got != "pkcs11:token=tpm;object=host\x00" {
					t.Errorf("private-key = %q", got)
				}
				if got := s["802-1x"]["private-key-password-flags"].Value(); got != uint32(4) {
					t.Errorf("private-key-password-flags = %v", got)
				}
				if got := len(s["ipv4"]["dns"].Value().([]uint32)); got != 1 {
					t.Errorf("dns entries = %d", got)
				}
			},
		},
		{
			name:    "unknown placeholder value",
			conn:    func() *pb.NetworkConnection { c := peapWifi(); c.Ieee8021X.Identity = "${hostname}"; return c }(),
			caFile:  "/etc/bor/network/ca-x.pem",
			wantErr: "no value",
		},
		{
			name:    "relative certificate path",
			conn:    func() *pb.NetworkConnection { c := peapWifi(); return c }(),
			caFile:  "../ca.pem",
			wantErr: "absolute",
		},
		{
			name:    "short passphrase",
			conn:    pskWifi("Office", "Office", "short"),
			wantErr: "passphrase",
		},
		{
			name:    "bad name",
			conn:    pskWifi("../evil", "Office", "correct horse"),
			wantErr: "name",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := BuildNetworkSettings(tt.conn, "u-1", tt.caFile, vars)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tt.check(t, s)
		})
	}
}

func TestNetworkUUID(t *testing.T) {
	a := NetworkUUID("node-1", "Corp")
	if a != NetworkUUID("node-1", "corp") {
		t.Error("the UUID must not depend on the case of the name")
	}
	if a == NetworkUUID("node-2", "Corp") {
		t.Error("two nodes must not share a UUID")
	}
	if len(a) != 36 || a[14] != '8' {
		t.Errorf("not a version 8 UUID: %s", a)
	}
}

func TestSyncNetworkAddsUpdatesAndRemoves(t *testing.T) {
	f := newFakeNM(t)
	deps := testNetworkDeps(t, f)
	ca := testCAPEM(t)
	pol := &pb.NetworkPolicy{
		Connections:  []*pb.NetworkConnection{pskWifi("Office", "Office", "correct horse"), peapWifi()},
		TrustAnchors: []*pb.NetworkTrustAnchor{{Name: "radius", Pem: ca}},
	}
	entries := []NetworkEntry{{ID: "p1", Name: "net", Priority: 10, Policy: pol}}

	res := SyncNetwork(context.Background(), deps, entries)
	if got := res.Policies["p1"]; got.Status != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT {
		t.Fatalf("status = %v: %s", got.Status, got.Message)
	}
	if !res.Changed || len(f.profiles) != 2 {
		t.Fatalf("changed=%v profiles=%d", res.Changed, len(f.profiles))
	}
	caFile := filepath.Join(deps.Dir, "ca-"+NetworkUUID("node-1", "Corp")+".pem")
	if data, err := os.ReadFile(caFile); err != nil || string(data) != ca {
		t.Fatalf("CA bundle not written: %v", err)
	}
	paths := NetworkManagedPaths(deps)
	if len(paths) != 4 { // two profiles, the CA bundle, the state file
		t.Fatalf("managed paths = %v", paths)
	}

	// A second run changes nothing.
	f.calls = nil
	res = SyncNetwork(context.Background(), deps, entries)
	if res.Changed || len(f.calls) != 0 {
		t.Fatalf("second run: changed=%v calls=%v", res.Changed, f.calls)
	}

	// A profile changed on the node is restored.
	for p, file := range f.files {
		if strings.Contains(file, "Office") {
			f.profiles[p]["802-11-wireless-security"]["psk"] = dbus.MakeVariant("tampered!")
			f.write(p)
		}
	}
	res = SyncNetwork(context.Background(), deps, entries)
	if !res.Changed || f.officePSK(t) != "correct horse" {
		t.Fatalf("tampered profile not restored (calls %v)", f.calls)
	}

	// A changed policy updates the profile in place.
	pol.Connections[0].Wifi.Psk = "new passphrase"
	f.calls = nil
	SyncNetwork(context.Background(), deps, entries)
	if strings.Join(f.calls, ",") != "update" || f.officePSK(t) != "new passphrase" {
		t.Fatalf("calls = %v", f.calls)
	}

	// Unbinding removes everything.
	res = SyncNetwork(context.Background(), deps, nil)
	if !res.Changed || len(f.profiles) != 0 {
		t.Fatalf("profiles left: %d", len(f.profiles))
	}
	if _, err := os.Stat(caFile); err == nil {
		t.Error("CA bundle left behind")
	}
	if _, err := os.Stat(deps.StatePath); err == nil {
		t.Error("state file left behind")
	}
	if got := NetworkManagedPaths(deps); len(got) != 0 {
		t.Errorf("managed paths after cleanup = %v", got)
	}
}

// activate marks the profile with the given name as the connection in
// use.
func (f *fakeNM) activate(name string, def bool) {
	for p, s := range f.profiles {
		if id, _ := s["connection"]["id"].Value().(string); id == name {
			uuid, _ := s["connection"]["uuid"].Value().(string)
			f.active = append(f.active, nm.Active{
				Path: "/active/1", Profile: p, UUID: uuid, ID: name, Activated: true, Default: def,
				Devices: []dbus.ObjectPath{"/dev/1"}, DeviceNames: []string{"wlan0"},
			})
		}
	}
}

func TestSyncNetworkCommitConfirm(t *testing.T) {
	newSetup := func(t *testing.T) (*fakeNM, *NetworkDeps, []NetworkEntry, *pb.NetworkPolicy) {
		f := newFakeNM(t)
		deps := testNetworkDeps(t, f)
		pol := &pb.NetworkPolicy{Connections: []*pb.NetworkConnection{pskWifi("Office", "Office", "correct horse")}}
		entries := []NetworkEntry{{ID: "p1", Priority: 10, Policy: pol}}
		SyncNetwork(context.Background(), deps, entries)
		f.activate("Office", true)
		f.calls = nil
		pol.Connections[0].Wifi.Psk = "new passphrase"
		return f, deps, entries, pol
	}

	t.Run("confirmed change is kept", func(t *testing.T) {
		f, deps, entries, _ := newSetup(t)
		confirmed := false
		deps.Confirm = func(context.Context) error { confirmed = true; return nil }
		res := SyncNetwork(context.Background(), deps, entries)
		if got := strings.Join(f.calls, ","); got != "checkpoint,update,activate,destroy" {
			t.Fatalf("calls = %s", got)
		}
		if !confirmed || res.Policies["p1"].Status != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT {
			t.Fatalf("confirmed=%v status=%v", confirmed, res.Policies["p1"].Status)
		}
	})

	t.Run("unreachable server rolls back and is not retried", func(t *testing.T) {
		f, deps, entries, pol := newSetup(t)
		deps.Confirm = func(context.Context) error { return errors.New("no route") }
		res := SyncNetwork(context.Background(), deps, entries)
		if got := strings.Join(f.calls, ","); got != "checkpoint,update,activate,rollback" {
			t.Fatalf("calls = %s", got)
		}
		if res.Policies["p1"].Status != pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR {
			t.Fatalf("status = %v", res.Policies["p1"].Status)
		}
		if f.officePSK(t) != "correct horse" {
			t.Fatal("the previous profile was not restored")
		}
		// The same content is not tried again.
		f.calls = nil
		res = SyncNetwork(context.Background(), deps, entries)
		if len(f.calls) != 0 || res.Policies["p1"].Status != pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR {
			t.Fatalf("retry: calls=%v status=%v", f.calls, res.Policies["p1"].Status)
		}
		// New content is.
		pol.Connections[0].Wifi.Psk = "third passphrase"
		deps.Confirm = func(context.Context) error { return nil }
		res = SyncNetwork(context.Background(), deps, entries)
		if res.Policies["p1"].Status != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT {
			t.Fatalf("after a new revision: %v %s", res.Policies["p1"].Status, res.Policies["p1"].Message)
		}
	})

	t.Run("connection that does not come up rolls back", func(t *testing.T) {
		f, deps, entries, _ := newSetup(t)
		f.activateBreaks = true
		start := time.Now()
		deps.Now = func() time.Time { return start.Add(time.Since(start) * 100000) } // the timeout passes at once
		SyncNetwork(context.Background(), deps, entries)
		if got := strings.Join(f.calls, ","); got != "checkpoint,update,activate,rollback" {
			t.Fatalf("calls = %s", got)
		}
	})
}

func TestSyncNetworkKeepsProfileInUseOnRemoval(t *testing.T) {
	f := newFakeNM(t)
	deps := testNetworkDeps(t, f)
	entries := []NetworkEntry{{ID: "p1", Priority: 10, Policy: &pb.NetworkPolicy{
		Connections: []*pb.NetworkConnection{pskWifi("Office", "Office", "correct horse")},
	}}}
	SyncNetwork(context.Background(), deps, entries)
	f.activate("Office", true)

	SyncNetwork(context.Background(), deps, nil)
	if len(f.profiles) != 1 {
		t.Fatal("the profile that carries the node's connection was deleted")
	}
	// Once the node is connected another way, it goes.
	f.active = nil
	SyncNetwork(context.Background(), deps, nil)
	if len(f.profiles) != 0 {
		t.Fatal("the stale profile was not removed after it went out of use")
	}
}

func TestSyncNetworkConflictsAndPriority(t *testing.T) {
	f := newFakeNM(t)
	deps := testNetworkDeps(t, f)
	mk := func(psk string) *pb.NetworkPolicy {
		return &pb.NetworkPolicy{Connections: []*pb.NetworkConnection{pskWifi("Office", "Office", psk)}}
	}

	// Higher priority wins as a whole.
	res := SyncNetwork(context.Background(), deps, []NetworkEntry{
		{ID: "low", Priority: 10, Policy: mk("low passphrase")},
		{ID: "high", Priority: 20, Policy: mk("high passphrase")},
	})
	if f.officePSK(t) != "high passphrase" {
		t.Fatal("the higher priority did not win")
	}
	if res.Policies["low"].Status != pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE {
		t.Fatalf("low = %v", res.Policies["low"].Status)
	}

	// Equal priorities: neither is applied, both report an error.
	res = SyncNetwork(context.Background(), deps, []NetworkEntry{
		{ID: "a", Priority: 10, Policy: mk("first passphrase")},
		{ID: "b", Priority: 10, Policy: mk("second passphrase")},
	})
	if len(f.profiles) != 0 {
		t.Fatal("a conflicting connection was applied")
	}
	for _, id := range []string{"a", "b"} {
		if res.Policies[id].Status != pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR {
			t.Errorf("%s = %v", id, res.Policies[id].Status)
		}
	}
}

func TestSyncNetworkUnmanagedProfiles(t *testing.T) {
	f := newFakeNM(t)
	deps := testNetworkDeps(t, f)
	add := func(id, typ, file string) dbus.ObjectPath {
		f.next++
		p := dbus.ObjectPath(fmt.Sprintf("/s/%d", f.next))
		f.profiles[p] = nm.Settings{"connection": {
			"id": dbus.MakeVariant(id), "uuid": dbus.MakeVariant("uuid-" + id), "type": dbus.MakeVariant(typ),
		}}
		f.files[p] = file
		return p
	}
	home := add("Home", nmTypeWifi, "/etc/NetworkManager/system-connections/Home.nmconnection")
	add("Cafe", nmTypeWifi, "/etc/NetworkManager/system-connections/Cafe.nmconnection")
	add("Wired connection 1", nmTypeEthernet, "/run/NetworkManager/system-connections/Wired connection 1.nmconnection")
	add("Work VPN", "vpn", "/etc/NetworkManager/system-connections/vpn.nmconnection")
	f.active = []nm.Active{{Profile: home, UUID: "uuid-Home", Activated: true, Default: true}}

	report := []NetworkEntry{{ID: "p1", Priority: 1, Policy: &pb.NetworkPolicy{
		UnmanagedProfiles: &pb.NetworkUnmanagedProfiles{Action: pb.NetworkUnmanagedAction_NETWORK_UNMANAGED_ACTION_REPORT},
	}}}
	res := SyncNetwork(context.Background(), deps, report)
	if got := res.Policies["p1"]; got.Status != pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT || !strings.Contains(got.Message, "2 ") {
		t.Fatalf("report: %v %s", got.Status, got.Message)
	}
	if strings.Contains(res.Policies["p1"].Message, "Home") {
		t.Error("the names of private networks must not be reported")
	}
	if len(f.profiles) != 4 {
		t.Fatal("report must not delete anything")
	}

	remove := []NetworkEntry{{ID: "p1", Priority: 1, Policy: &pb.NetworkPolicy{
		UnmanagedProfiles: &pb.NetworkUnmanagedProfiles{Action: pb.NetworkUnmanagedAction_NETWORK_UNMANAGED_ACTION_REMOVE},
	}}}
	SyncNetwork(context.Background(), deps, remove)
	// Cafe goes; Home is in use, the wired default lives in /run and
	// the VPN is another type.
	if len(f.profiles) != 3 {
		t.Fatalf("profiles left = %d", len(f.profiles))
	}
	if _, ok := f.profiles[home]; !ok {
		t.Fatal("the profile in use was deleted")
	}
}

func TestSyncNetworkDaemonSettings(t *testing.T) {
	f := newFakeNM(t)
	deps := testNetworkDeps(t, f)
	yes := true
	pol := &pb.NetworkPolicy{Daemon: &pb.NetworkDaemonSettings{
		ConnectivityCheck: &yes, ConnectivityCheckUri: "https://check.example.org/", WifiScanRandomMac: &yes,
		NoAutoDefault: &yes, UnmanagedDevices: []string{"veth*"},
	}}
	entries := []NetworkEntry{{ID: "p1", Priority: 1, Policy: pol}}
	res := SyncNetwork(context.Background(), deps, entries)
	if res.Policies["p1"].Status != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT || f.reloads != 1 {
		t.Fatalf("status=%v reloads=%d", res.Policies["p1"].Status, f.reloads)
	}
	want := networkConfHeader + `
[main]
no-auto-default=*

[device]
wifi.scan-rand-mac-address=yes

[connectivity]
enabled=true
uri=https://check.example.org/

[keyfile]
unmanaged-devices=interface-name:veth*
`
	if got, _ := os.ReadFile(deps.ConfDropIn); string(got) != want {
		t.Fatalf("drop-in:\n%s", got)
	}

	// A pattern that matches the interface in use is refused.
	f.active = []nm.Active{{UUID: "x", Activated: true, Default: true, DeviceNames: []string{"wlan0"}}}
	pol.Daemon.UnmanagedDevices = []string{"wl*"}
	res = SyncNetwork(context.Background(), deps, entries)
	if res.Policies["p1"].Status != pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR {
		t.Fatalf("status = %v", res.Policies["p1"].Status)
	}
	if got, _ := os.ReadFile(deps.ConfDropIn); string(got) != want {
		t.Fatal("the drop-in was changed although the setting was refused")
	}

	// Unbinding removes the drop-in.
	SyncNetwork(context.Background(), deps, nil)
	if _, err := os.Stat(deps.ConfDropIn); err == nil {
		t.Fatal("drop-in left behind")
	}
}

func TestSyncNetworkInapplicableAndSuspended(t *testing.T) {
	entries := []NetworkEntry{{ID: "p1", Priority: 1, Policy: &pb.NetworkPolicy{
		Connections: []*pb.NetworkConnection{pskWifi("Office", "Office", "correct horse")},
	}}}
	deps := testNetworkDeps(t, nil)
	res := SyncNetwork(context.Background(), deps, entries)
	if res.Policies["p1"].Status != pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE {
		t.Fatalf("without NetworkManager: %v", res.Policies["p1"].Status)
	}

	f := newFakeNM(t)
	deps = testNetworkDeps(t, f)
	if err := SaveNetworkSuspension(deps.SuspendPath, NetworkSuspension{Until: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	res = SyncNetwork(context.Background(), deps, entries)
	if res.Policies["p1"].Status != pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT || len(f.profiles) != 0 {
		t.Fatalf("suspended: %v, %d profiles", res.Policies["p1"].Status, len(f.profiles))
	}
	// An expired suspension no longer counts.
	if err := SaveNetworkSuspension(deps.SuspendPath, NetworkSuspension{Until: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	res = SyncNetwork(context.Background(), deps, entries)
	if res.Policies["p1"].Status != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT {
		t.Fatalf("after the suspension: %v", res.Policies["p1"].Status)
	}
}
