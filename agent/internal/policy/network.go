// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/VuteTech/Bor/agent/internal/nm"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Paths of the network policy type.
const (
	// NetworkDir holds the CA certificate bundles the profiles refer to.
	NetworkDir = "/etc/bor/network"
	// NetworkConfDropIn is the NetworkManager configuration drop-in.
	NetworkConfDropIn = "/etc/NetworkManager/conf.d/90-bor.conf"
	// NetworkStateFile records the profiles Bor created.
	NetworkStateFile = "/var/lib/bor/agent/network-state.json"
	// NetworkSuspendFile holds a local, time-limited suspension of
	// enforcement.
	NetworkSuspendFile = "/var/lib/bor/agent/network-suspend.json"
)

const networkConfHeader = "# Managed by Bor. Changes to this file are overwritten.\n"

// NetworkManager connection types this type manages.
const (
	nmTypeWifi     = "802-11-wireless"
	nmTypeEthernet = "802-3-ethernet"
)

// Defaults of the commit-confirm step.
const (
	networkRollbackSeconds   = 120
	networkActivationTimeout = 45 * time.Second
	networkConfirmTimeout    = 50 * time.Second
	networkCertWarnDays      = 30
)

// Schema ids of the compliance items.
const (
	networkItemConnection = "connection"
	networkItemDaemon     = "networkmanager"
	networkItemUnmanaged  = "other-profiles"
)

// The server validates all of this; the agent checks again, because the
// values become profile names, file names and configuration lines.
var (
	networkNameRE       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
	networkAnchorNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	networkUserRE       = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	networkZoneRE       = regexp.MustCompile(`^[A-Za-z0-9_-]{1,17}$`)
	networkIfaceRE      = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
	networkIfaceGlobRE  = regexp.MustCompile(`^[A-Za-z0-9_.*?-]{1,15}$`)
	networkURLRE        = regexp.MustCompile(`^https?://[A-Za-z0-9._~:/?&=%@+,\[\]-]{1,500}$`)
)

// NetworkBackend is the part of NetworkManager the type uses.
// *nm.Client implements it.
type NetworkBackend interface {
	Version() (string, error)
	Profiles() ([]nm.Profile, error)
	Profile(p dbus.ObjectPath) (nm.Profile, error)
	ByUUID(uuid string) (dbus.ObjectPath, bool, error)
	Add(s nm.Settings) (dbus.ObjectPath, error)
	Update(p dbus.ObjectPath, s nm.Settings) error
	Delete(p dbus.ObjectPath) error
	ActiveConnections() ([]nm.Active, error)
	Activate(profile, device dbus.ObjectPath) (dbus.ObjectPath, error)
	CheckpointCreate(timeoutSeconds, flags uint32) (dbus.ObjectPath, error)
	CheckpointDestroy(cp dbus.ObjectPath) error
	CheckpointRollback(cp dbus.ObjectPath) error
	ReloadConfig() error
	Devices() ([]nm.Device, error)
}

// NetworkDeps are the surroundings of a sync; tests replace them.
type NetworkDeps struct {
	// Backend is nil on a node without a running NetworkManager.
	Backend NetworkBackend
	Dir     string
	// ConfDropIn is the NetworkManager drop-in file.
	ConfDropIn  string
	StatePath   string
	SuspendPath string
	// NodeID makes the profile UUIDs differ between nodes.
	NodeID string
	// Vars are the placeholder values: hostname, fqdn, node_id,
	// machine_id.
	Vars map[string]string
	// Confirm reports whether the Bor server can still be reached. It
	// is called after a change to the connection in use; an error rolls
	// the change back.
	Confirm func(ctx context.Context) error
	// BeforeWrite is called with the paths about to change, so the file
	// watcher does not take the agent's own writes for tampering.
	BeforeWrite func(paths ...string)
	Now         func() time.Time
	// Poll is the pause between two looks at an activation.
	Poll time.Duration
	// IssueCertificate asks the Bor server for a device certificate.
	IssueCertificate func(ctx context.Context, policyID, name string, csrPEM []byte) (certPEM, chainPEM []byte, err error)
	// ScepRelay passes a SCEP message to the service a policy names.
	ScepRelay func(ctx context.Context, policyID, name, operation string, message []byte) ([]byte, error)
	// RegisterPeer tells the server the WireGuard public key of the node
	// and returns the addresses reserved for it.
	RegisterPeer func(ctx context.Context, policyID, connection, publicKey string) ([]string, error)
	// ServerIPs returns the addresses of the Bor server.
	ServerIPs func() []string
	// PluginDirs are the directories with the descriptions of the
	// installed VPN plugins.
	PluginDirs []string
}

// DefaultNetworkDeps returns the production paths.
func DefaultNetworkDeps() *NetworkDeps {
	return &NetworkDeps{
		PluginDirs: []string{"/usr/lib/NetworkManager/VPN", "/etc/NetworkManager/VPN"},
		Dir:        NetworkDir, ConfDropIn: NetworkConfDropIn,
		StatePath: NetworkStateFile, SuspendPath: NetworkSuspendFile,
		Now: time.Now, Poll: time.Second,
	}
}

// NetworkEntry is one bound network policy.
type NetworkEntry struct {
	ID       string
	Name     string
	Priority int32
	// Version is the version of the policy, reported back with its result.
	Version int32
	Policy  *pb.NetworkPolicy
}

// NetworkPolicyResult is the compliance of one policy.
type NetworkPolicyResult struct {
	Status  pb.ComplianceStatus
	Message string
	Items   []*pb.ComplianceItemResult
}

// NetworkResult is the outcome of a sync.
type NetworkResult struct {
	// Changed is true when something on the node was changed.
	Changed bool
	// Fallback is true when a fallback profile is part of the policies,
	// which needs a closer watch on the connection.
	Fallback bool
	Policies map[string]NetworkPolicyResult
}

// networkProfileState is what the agent remembers about a profile it
// created.
type networkProfileState struct {
	Name string `json:"name"`
	// Hash is the SHA-256 of the settings last applied.
	Hash string `json:"hash"`
	// File is where NetworkManager stores the profile, and FileHash the
	// SHA-256 of that file after the agent's last write.
	File     string `json:"file,omitempty"`
	FileHash string `json:"file_hash,omitempty"`
	// CAFile is the CA bundle written for the profile.
	CAFile string `json:"ca_file,omitempty"`
	// FailedHash is the settings hash of a change that was rolled back.
	FailedHash string `json:"failed_hash,omitempty"`
	// FailedReason says why.
	FailedReason string `json:"failed_reason,omitempty"`
	// PolicyID is the policy the profile came from.
	PolicyID string `json:"policy_id,omitempty"`
	// Files are further files written for the profile (keys).
	Files []string `json:"files,omitempty"`
	// KeepDays is how long the profile stays after it left the policy,
	// StaleSince when it left.
	KeepDays   int32      `json:"keep_days,omitempty"`
	StaleSince *time.Time `json:"stale_since,omitempty"`
}

// NetworkState is the content of the state file.
type NetworkState struct {
	Profiles map[string]*networkProfileState `json:"profiles"`
	// Certs are the device certificates, by lower-case name.
	Certs map[string]*networkCertState `json:"certs,omitempty"`
	// Wireguard holds the WireGuard keys, by profile UUID.
	Wireguard map[string]*networkWGState `json:"wireguard,omitempty"`
	// LastManagedActive is when a managed profile other than a fallback
	// was last seen connected.
	LastManagedActive time.Time `json:"last_managed_active,omitempty"`
}

// empty reports whether nothing is left to remember.
func (st *NetworkState) empty() bool {
	return len(st.Profiles) == 0 && len(st.Certs) == 0 && len(st.Wireguard) == 0
}

func (st *NetworkState) init() *NetworkState {
	if st.Profiles == nil {
		st.Profiles = map[string]*networkProfileState{}
	}
	if st.Certs == nil {
		st.Certs = map[string]*networkCertState{}
	}
	if st.Wireguard == nil {
		st.Wireguard = map[string]*networkWGState{}
	}
	return st
}

// LoadNetworkState reads the state file; a missing file is an empty
// state.
func LoadNetworkState(p string) *NetworkState {
	st := (&NetworkState{}).init()
	data, err := os.ReadFile(p) //nolint:gosec // fixed agent state path
	if err != nil {
		return st
	}
	if json.Unmarshal(data, st) != nil {
		st = &NetworkState{}
	}
	return st.init()
}

func (st *NetworkState) save(p string) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if err := WriteFileAtomically(p, append(data, '\n')); err != nil {
		return err
	}
	return os.Chmod(p, 0o600)
}

// NetworkManagedPaths returns the files the watcher guards: the stored
// profiles, their CA bundles, the drop-in and the state file, as far as
// they exist.
func NetworkManagedPaths(deps *NetworkDeps) []string {
	st := LoadNetworkState(deps.StatePath)
	var paths []string
	add := func(p string) {
		if p == "" {
			return
		}
		if _, err := os.Stat(p); err == nil {
			paths = append(paths, p)
		}
	}
	for _, ps := range st.Profiles {
		add(ps.File)
	}
	// Everything in the directory is the agent's: CA bundles, device
	// certificates and keys.
	material, _ := filepath.Glob(filepath.Join(deps.Dir, "*"))
	for _, m := range material {
		if !strings.HasSuffix(m, ".tmp") {
			add(m)
		}
	}
	add(deps.ConfDropIn)
	if !st.empty() {
		add(deps.StatePath)
	}
	sort.Strings(paths)
	return paths
}

// IsNetworkManagedPath reports whether a changed path belongs to this
// type.
func IsNetworkManagedPath(deps *NetworkDeps, p string) bool {
	if p == deps.ConfDropIn || p == deps.StatePath || strings.HasPrefix(p, deps.Dir+string(filepath.Separator)) {
		return true
	}
	for _, ps := range LoadNetworkState(deps.StatePath).Profiles {
		if ps.File == p {
			return true
		}
	}
	return false
}

// NetworkSuspension is a local, time-limited pause of enforcement.
type NetworkSuspension struct {
	Until time.Time `json:"until"`
	// Reported is set once the server has been told.
	Reported bool `json:"reported"`
}

// LoadNetworkSuspension returns the suspension in force, or nil.
func LoadNetworkSuspension(p string, now time.Time) *NetworkSuspension {
	data, err := os.ReadFile(p) //nolint:gosec // fixed agent state path
	if err != nil {
		return nil
	}
	var s NetworkSuspension
	if json.Unmarshal(data, &s) != nil || !now.Before(s.Until) {
		return nil
	}
	return &s
}

// SaveNetworkSuspension writes a suspension; a zero Until removes it.
func SaveNetworkSuspension(p string, s NetworkSuspension) error {
	if s.Until.IsZero() {
		err := os.Remove(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if err := WriteFileAtomically(p, append(data, '\n')); err != nil {
		return err
	}
	return os.Chmod(p, 0o600)
}

// NetworkUUID derives the UUID of a managed profile from the node and
// the profile name, so applying a policy twice gives the same profile
// and two nodes never share a UUID. It is a version 8 (custom) UUID
// built from SHA-256.
func NetworkUUID(nodeID, name string) string {
	sum := sha256.Sum256([]byte("bor-network|" + nodeID + "|" + strings.ToLower(name)))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x80
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// networkDesired is a connection chosen for the node.
type networkDesired struct {
	conn     *pb.NetworkConnection
	policyID string
	anchors  map[string]string // lower-case name -> PEM
}

// networkPlan is the merged intent of all bound policies.
type networkPlan struct {
	connections map[string]*networkDesired // by lower-case name
	// conflicts lists, per lower-case connection name, the policies of
	// equal priority that define it.
	conflicts map[string][]string
	// overridden maps policy id -> connection names another policy won.
	overridden map[string][]string
	daemon     *pb.NetworkDaemonSettings
	// daemonConflict is set when policies of equal priority disagree
	// about a daemon setting.
	daemonConflict string
	daemonPolicies []string
	unmanaged      pb.NetworkUnmanagedAction
	// certs are the device certificates, by lower-case name.
	certs map[string]*networkCertDesired
	// held lists the policies the server told this node to wait with.
	held map[string]bool
	// daemonHeld is set when a held policy carries daemon settings, so
	// the drop-in stays as it is.
	daemonHeld bool
}

// compileNetwork merges the bound policies. A connection name defined
// by several policies goes to the highest binding priority as a whole;
// with equal priorities none is applied.
func compileNetwork(entries []NetworkEntry) *networkPlan {
	plan := &networkPlan{
		connections: map[string]*networkDesired{},
		conflicts:   map[string][]string{},
		overridden:  map[string][]string{},
		daemon:      &pb.NetworkDaemonSettings{},
		certs:       map[string]*networkCertDesired{},
		held:        map[string]bool{},
	}
	sorted := append([]NetworkEntry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority > sorted[j].Priority
		}
		return sorted[i].ID < sorted[j].ID
	})

	prio := map[string]int32{}
	applied := sorted[:0:0]
	for _, e := range sorted {
		if e.Policy == nil {
			continue
		}
		if e.Policy.GetHold() {
			plan.held[e.ID] = true
			plan.daemonHeld = plan.daemonHeld || e.Policy.GetDaemon() != nil
			continue
		}
		applied = append(applied, e)
		for _, dc := range e.Policy.GetDeviceCertificates() {
			key := strings.ToLower(dc.GetName())
			if _, taken := plan.certs[key]; !taken {
				plan.certs[key] = &networkCertDesired{def: dc, policyID: e.ID}
			}
		}
		anchors := map[string]string{}
		for _, a := range e.Policy.GetTrustAnchors() {
			anchors[strings.ToLower(a.GetName())] = a.GetPem()
		}
		for _, c := range e.Policy.GetConnections() {
			key := strings.ToLower(c.GetName())
			cur, ok := plan.connections[key]
			switch {
			case !ok && len(plan.conflicts[key]) == 0:
				plan.connections[key] = &networkDesired{conn: c, policyID: e.ID, anchors: anchors}
				prio[key] = e.Priority
			case prio[key] == e.Priority:
				if ok {
					plan.conflicts[key] = append(plan.conflicts[key], cur.policyID)
					delete(plan.connections, key)
				}
				plan.conflicts[key] = append(plan.conflicts[key], e.ID)
			default:
				plan.overridden[e.ID] = append(plan.overridden[e.ID], c.GetName())
			}
		}
		if a := e.Policy.GetUnmanagedProfiles().GetAction(); a > plan.unmanaged {
			plan.unmanaged = a
		}
	}
	mergeNetworkDaemon(plan, applied)
	return plan
}

// mergeNetworkDaemon merges the daemon settings key by key: the highest
// priority that sets a key wins, and the device lists add up.
func mergeNetworkDaemon(plan *networkPlan, sorted []NetworkEntry) {
	type setter struct {
		priority int32
		value    string
	}
	seen := map[string]setter{}
	// claim reports whether this policy's value for key is the one to
	// use, and notes a disagreement between equal priorities.
	claim := func(key, value string, priority int32) bool {
		prev, ok := seen[key]
		if !ok {
			seen[key] = setter{priority, value}
			return true
		}
		if prev.priority == priority && prev.value != value && plan.daemonConflict == "" {
			plan.daemonConflict = key
		}
		return false
	}
	devices := map[string]bool{}
	for _, e := range sorted {
		d := e.Policy.GetDaemon()
		if d == nil {
			continue
		}
		used := false
		if d.ConnectivityCheck != nil {
			used = true
			if claim("connectivity check", fmt.Sprint(d.GetConnectivityCheck()), e.Priority) {
				v := d.GetConnectivityCheck()
				plan.daemon.ConnectivityCheck = &v
			}
		}
		if d.GetConnectivityCheckUri() != "" {
			used = true
			if claim("connectivity check URL", d.GetConnectivityCheckUri(), e.Priority) {
				plan.daemon.ConnectivityCheckUri = d.GetConnectivityCheckUri()
			}
		}
		if d.WifiScanRandomMac != nil {
			used = true
			if claim("random MAC address while scanning", fmt.Sprint(d.GetWifiScanRandomMac()), e.Priority) {
				v := d.GetWifiScanRandomMac()
				plan.daemon.WifiScanRandomMac = &v
			}
		}
		if d.NoAutoDefault != nil {
			used = true
			if claim("default wired profile", fmt.Sprint(d.GetNoAutoDefault()), e.Priority) {
				v := d.GetNoAutoDefault()
				plan.daemon.NoAutoDefault = &v
			}
		}
		for _, dev := range d.GetUnmanagedDevices() {
			used = true
			if !devices[dev] {
				devices[dev] = true
				plan.daemon.UnmanagedDevices = append(plan.daemon.UnmanagedDevices, dev)
			}
		}
		if used {
			plan.daemonPolicies = append(plan.daemonPolicies, e.ID)
		}
	}
	sort.Strings(plan.daemon.UnmanagedDevices)
}

// expandNetworkVars replaces the placeholders of an identity.
func expandNetworkVars(s string, vars map[string]string) (string, error) {
	if !strings.Contains(s, "${") {
		return s, nil
	}
	out := s
	for _, k := range []string{"hostname", "fqdn", "node_id", "machine_id"} {
		ph := "${" + k + "}"
		if !strings.Contains(out, ph) {
			continue
		}
		v := vars[k]
		if v == "" {
			return "", fmt.Errorf("the node has no value for %s", ph)
		}
		out = strings.ReplaceAll(out, ph, v)
	}
	if strings.Contains(out, "${") {
		return "", fmt.Errorf("unknown placeholder in %q", s)
	}
	return out, nil
}

func networkPrintable(s string, maxLen int) bool {
	if len(s) > maxLen {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// networkCertValue encodes a certificate reference the way
// NetworkManager expects it: a NUL-terminated "file://" or "pkcs11:"
// URI.
func networkCertValue(ref string) ([]byte, error) {
	if strings.HasPrefix(ref, "pkcs11:") {
		if !networkPrintable(ref, 1024) || strings.ContainsAny(ref, " \"'\\") {
			return nil, fmt.Errorf("invalid pkcs11: URI")
		}
		return append([]byte(ref), 0), nil
	}
	if !strings.HasPrefix(ref, "/") || path.Clean(ref) != ref || !networkPrintable(ref, 1024) {
		return nil, fmt.Errorf("%q is not an absolute file path or a pkcs11: URI", ref)
	}
	return append([]byte("file://"+ref), 0), nil
}

func networkSecretFlags(src pb.NetworkSecretSource) uint32 {
	switch src {
	case pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_SAVED:
		return 1
	case pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_ASK:
		return 2
	case pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_NONE:
		return 4
	}
	return 0
}

// BuildNetworkSettings turns a connection into NetworkManager settings.
// caFile is the CA bundle written for the connection, or empty.
func BuildNetworkSettings(c *pb.NetworkConnection, uuid, caFile string, vars map[string]string) (nm.Settings, error) {
	return buildNetworkSettings(c, uuid, &networkExtra{CAFile: caFile}, vars)
}

func buildNetworkSettings(c *pb.NetworkConnection, uuid string, ex *networkExtra, vars map[string]string) (nm.Settings, error) {
	if !networkNameRE.MatchString(c.GetName()) {
		return nil, fmt.Errorf("invalid connection name")
	}
	v := dbus.MakeVariant
	conn := map[string]dbus.Variant{
		"id":   v(c.GetName()),
		"uuid": v(uuid),
	}
	s := nm.Settings{
		"connection": conn,
		// The marker lets an administrator see on the node where the
		// profile comes from.
		"user": {"data": v(map[string]string{"org.getbor.managed": "true"})},
	}
	// A fallback profile is only brought up by the agent. A plugin VPN
	// starts with the connections it is always on with, or when a user
	// asks, unless the policy says it connects by itself.
	pluginVPN := c.GetKind() == pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN
	if (c.Autoconnect != nil && !c.GetAutoconnect()) || c.GetFallback() || (pluginVPN && c.Autoconnect == nil) {
		conn["autoconnect"] = v(false)
	}
	if len(ex.Secondaries) > 0 {
		conn["secondaries"] = v(ex.Secondaries)
	}
	if p := c.GetAutoconnectPriority(); p != 0 {
		if p < -999 || p > 999 {
			return nil, fmt.Errorf("invalid priority")
		}
		conn["autoconnect-priority"] = v(p)
	}
	if len(c.GetUsers()) > 0 {
		perms := make([]string, 0, len(c.GetUsers()))
		for _, u := range c.GetUsers() {
			if !networkUserRE.MatchString(u) {
				return nil, fmt.Errorf("invalid user name %q", u)
			}
			perms = append(perms, "user:"+u+":")
		}
		conn["permissions"] = v(perms)
	}
	switch c.GetMetered() {
	case pb.NetworkMetered_NETWORK_METERED_YES:
		conn["metered"] = v(int32(1))
	case pb.NetworkMetered_NETWORK_METERED_NO:
		conn["metered"] = v(int32(2))
	}
	if z := c.GetZone(); z != "" {
		if !networkZoneRE.MatchString(z) {
			return nil, fmt.Errorf("invalid firewall zone")
		}
		conn["zone"] = v(z)
	}
	if i := c.GetInterfaceName(); i != "" {
		if !networkIfaceRE.MatchString(i) {
			return nil, fmt.Errorf("invalid interface name")
		}
		conn["interface-name"] = v(i)
	}

	device := map[string]dbus.Variant{}
	switch c.GetMacAddress() {
	case pb.NetworkMacAddressMode_NETWORK_MAC_ADDRESS_MODE_PERMANENT:
		device["assigned-mac-address"] = v("permanent")
	case pb.NetworkMacAddressMode_NETWORK_MAC_ADDRESS_MODE_RANDOM:
		device["assigned-mac-address"] = v("random")
	case pb.NetworkMacAddressMode_NETWORK_MAC_ADDRESS_MODE_STABLE:
		device["assigned-mac-address"] = v("stable")
	}

	x := c.GetIeee8021X()
	switch c.GetKind() {
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIFI:
		w := c.GetWifi()
		if w == nil || w.GetSsid() == "" || len(w.GetSsid()) > 32 {
			return nil, fmt.Errorf("invalid Wi-Fi network name")
		}
		conn["type"] = v(nmTypeWifi)
		device["ssid"] = v([]byte(w.GetSsid()))
		device["mode"] = v("infrastructure")
		if w.GetHidden() {
			device["hidden"] = v(true)
		}
		s[nmTypeWifi] = device
		sec := map[string]dbus.Variant{}
		enterprise := false
		switch w.GetSecurity() {
		case pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_OPEN:
		case pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_OWE:
			sec["key-mgmt"] = v("owe")
		case pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_WPA_PSK, pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_SAE:
			if w.GetSecurity() == pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_SAE {
				sec["key-mgmt"] = v("sae")
			} else {
				sec["key-mgmt"] = v("wpa-psk")
			}
			if l := len(w.GetPsk()); l < 8 || l > 63 || !networkPrintable(w.GetPsk(), 63) {
				return nil, fmt.Errorf("the Wi-Fi passphrase is missing or invalid")
			}
			sec["psk"] = v(w.GetPsk())
		case pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_WPA_EAP:
			sec["key-mgmt"] = v("wpa-eap")
			enterprise = true
		case pb.NetworkWifiSecurity_NETWORK_WIFI_SECURITY_WPA_EAP_SUITE_B_192:
			sec["key-mgmt"] = v("wpa-eap-suite-b-192")
			enterprise = true
		default:
			return nil, fmt.Errorf("unknown Wi-Fi security mode")
		}
		switch w.GetPmf() {
		case pb.NetworkPmf_NETWORK_PMF_DISABLED:
			sec["pmf"] = v(int32(1))
		case pb.NetworkPmf_NETWORK_PMF_OPTIONAL:
			sec["pmf"] = v(int32(2))
		case pb.NetworkPmf_NETWORK_PMF_REQUIRED:
			sec["pmf"] = v(int32(3))
		}
		if len(sec) > 0 {
			if _, ok := sec["key-mgmt"]; !ok {
				return nil, fmt.Errorf("protected management frames need a security mode")
			}
			s["802-11-wireless-security"] = sec
		}
		if enterprise != (x != nil) {
			return nil, fmt.Errorf("802.1X settings and the Wi-Fi security mode do not match")
		}
	case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_ETHERNET:
		conn["type"] = v(nmTypeEthernet)
		s[nmTypeEthernet] = device
	default:
		if err := buildNetworkKind(c, s, ex, vars); err != nil {
			return nil, err
		}
	}

	if x != nil {
		sec, err := buildNetwork8021x(x, ex, vars)
		if err != nil {
			return nil, err
		}
		s["802-1x"] = sec
	}

	wg := c.GetKind() == pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD
	if ip, err := buildNetworkIP(c.GetIpv4(), false, ex.WGAddresses, wg); err != nil {
		return nil, err
	} else if ip != nil {
		s["ipv4"] = ip
	}
	if ip, err := buildNetworkIP(c.GetIpv6(), true, ex.WGAddresses, wg); err != nil {
		return nil, err
	} else if ip != nil {
		s["ipv6"] = ip
	}
	if pac := c.GetProxyPacUrl(); pac != "" {
		if !networkURLRE.MatchString(pac) {
			return nil, fmt.Errorf("invalid proxy configuration URL")
		}
		s["proxy"] = map[string]dbus.Variant{"method": v(int32(1)), "pac-url": v(pac)}
	}
	networkAddServerRules(c, s, ex)
	return s, nil
}

func buildNetwork8021x(x *pb.Network8021X, ex *networkExtra, vars map[string]string) (map[string]dbus.Variant, error) {
	v := dbus.MakeVariant
	caFile := ex.CAFile
	sec := map[string]dbus.Variant{}
	identity, err := expandNetworkVars(x.GetIdentity(), vars)
	if err != nil {
		return nil, err
	}
	anon, err := expandNetworkVars(x.GetAnonymousIdentity(), vars)
	if err != nil {
		return nil, err
	}
	if !networkPrintable(identity, 255) || !networkPrintable(anon, 255) {
		return nil, fmt.Errorf("invalid identity")
	}
	// NetworkManager refuses an 802.1X profile without an identity.
	if identity == "" {
		return nil, fmt.Errorf("the identity is missing")
	}
	sec["identity"] = v(identity)
	if anon != "" {
		sec["anonymous-identity"] = v(anon)
	}
	if caFile != "" {
		ca, cerr := networkCertValue(caFile)
		if cerr != nil {
			return nil, cerr
		}
		sec["ca-cert"] = v(ca)
	}
	if x.GetSystemCaCerts() {
		sec["system-ca-certs"] = v(true)
	}
	if d := x.GetDomainSuffixMatch(); d != "" {
		if !networkPrintable(d, 253) || strings.ContainsAny(d, " ;") {
			return nil, fmt.Errorf("invalid server domain")
		}
		sec["domain-suffix-match"] = v(d)
	}
	if alts := x.GetAltsubjectMatches(); len(alts) > 0 {
		for _, a := range alts {
			if !networkPrintable(a, 260) || strings.ContainsAny(a, " ;") {
				return nil, fmt.Errorf("invalid subject alternative name")
			}
		}
		sec["altsubject-matches"] = v(alts)
	}

	password := func() error {
		flags := networkSecretFlags(x.GetPasswordSource())
		switch x.GetPasswordSource() {
		case pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY:
			if x.GetPassword() == "" || !networkPrintable(x.GetPassword(), 255) {
				return fmt.Errorf("the password is missing or invalid")
			}
			sec["password"] = v(x.GetPassword())
		case pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_SAVED, pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_USER_ASK:
			sec["password-flags"] = v(flags)
		default:
			return fmt.Errorf("the source of the password is not set")
		}
		return nil
	}
	phase2 := func() error {
		switch x.GetPhase2Auth() {
		case pb.NetworkPhase2Auth_NETWORK_PHASE2_AUTH_MSCHAPV2:
			sec["phase2-auth"] = v("mschapv2")
		case pb.NetworkPhase2Auth_NETWORK_PHASE2_AUTH_PAP:
			sec["phase2-auth"] = v("pap")
		case pb.NetworkPhase2Auth_NETWORK_PHASE2_AUTH_GTC:
			sec["phase2-auth"] = v("gtc")
		default:
			return fmt.Errorf("the inner authentication is not set")
		}
		return nil
	}

	validated := caFile != "" || x.GetSystemCaCerts()
	switch x.GetEap() {
	case pb.NetworkEapMethod_NETWORK_EAP_METHOD_TLS:
		sec["eap"] = v([]string{"tls"})
		certRef, keyRef := x.GetClientCert(), x.GetPrivateKey()
		if x.GetDeviceCertificate() != "" {
			if ex.CertFile == "" || ex.KeyFile == "" {
				return nil, fmt.Errorf("the device certificate %q is not available", x.GetDeviceCertificate())
			}
			certRef, keyRef = ex.CertFile, ex.KeyFile
		}
		cert, cerr := networkCertValue(certRef)
		if cerr != nil {
			return nil, fmt.Errorf("client certificate: %w", cerr)
		}
		key, kerr := networkCertValue(keyRef)
		if kerr != nil {
			return nil, fmt.Errorf("private key: %w", kerr)
		}
		sec["client-cert"] = v(cert)
		sec["private-key"] = v(key)
		switch {
		case x.GetDeviceCertificate() != "":
			// The key the agent made has no password.
			sec["private-key-password-flags"] = v(uint32(4))
		case x.GetPrivateKeyPasswordSource() == pb.NetworkSecretSource_NETWORK_SECRET_SOURCE_POLICY:
			if x.GetPrivateKeyPassword() == "" || !networkPrintable(x.GetPrivateKeyPassword(), 255) {
				return nil, fmt.Errorf("the private key password is missing or invalid")
			}
			sec["private-key-password"] = v(x.GetPrivateKeyPassword())
		default:
			sec["private-key-password-flags"] = v(networkSecretFlags(x.GetPrivateKeyPasswordSource()))
		}
	case pb.NetworkEapMethod_NETWORK_EAP_METHOD_PEAP:
		sec["eap"] = v([]string{"peap"})
		if err := phase2(); err != nil {
			return nil, err
		}
		if err := password(); err != nil {
			return nil, err
		}
	case pb.NetworkEapMethod_NETWORK_EAP_METHOD_TTLS:
		sec["eap"] = v([]string{"ttls"})
		if err := phase2(); err != nil {
			return nil, err
		}
		if err := password(); err != nil {
			return nil, err
		}
	case pb.NetworkEapMethod_NETWORK_EAP_METHOD_PWD:
		sec["eap"] = v([]string{"pwd"})
		if err := password(); err != nil {
			return nil, err
		}
		validated = true
	default:
		return nil, fmt.Errorf("unknown EAP method")
	}
	// Never create a profile that would give credentials to any server.
	if !validated {
		return nil, fmt.Errorf("the profile does not validate the authentication server")
	}
	return sec, nil
}

// networkSplitPrefix parses "address/prefix".
func networkSplitPrefix(s string, v6 bool) (addr string, prefix uint32, ok bool) {
	ip, ipnet, err := net.ParseCIDR(s)
	if err != nil || (ip.To4() == nil) != v6 {
		return "", 0, false
	}
	ones, _ := ipnet.Mask.Size()
	return ip.String(), uint32(ones), true //nolint:gosec // a prefix length is at most 128
}

// buildNetworkIP renders the ipv4 or ipv6 setting. extra holds further
// addresses of both families (the ones the server reserved for a
// WireGuard connection); wireguard profiles have no automatic method.
func buildNetworkIP(ip *pb.NetworkIpSettings, v6 bool, extra []string, wireguard bool) (map[string]dbus.Variant, error) {
	var family []string
	for _, a := range extra {
		if strings.Contains(a, ":") == v6 {
			family = append(family, a)
		}
	}
	if ip == nil && len(family) == 0 && !wireguard {
		return nil, nil
	}
	v := dbus.MakeVariant
	out := map[string]dbus.Variant{}
	addresses := append(append([]string(nil), ip.GetAddresses()...), family...)
	method := ip.GetMethod()
	if len(addresses) > 0 {
		method = pb.NetworkIpMethod_NETWORK_IP_METHOD_MANUAL
	}
	switch method {
	case pb.NetworkIpMethod_NETWORK_IP_METHOD_UNSPECIFIED, pb.NetworkIpMethod_NETWORK_IP_METHOD_AUTO:
		out["method"] = v("auto")
		if wireguard {
			out["method"] = v("disabled")
		}
	case pb.NetworkIpMethod_NETWORK_IP_METHOD_DISABLED:
		out["method"] = v("disabled")
	case pb.NetworkIpMethod_NETWORK_IP_METHOD_LINK_LOCAL:
		out["method"] = v("link-local")
	case pb.NetworkIpMethod_NETWORK_IP_METHOD_MANUAL:
		if len(addresses) == 0 {
			return nil, fmt.Errorf("the manual method needs an address")
		}
		out["method"] = v("manual")
	default:
		return nil, fmt.Errorf("unknown IP method")
	}
	if len(addresses) > 0 {
		data := make([]map[string]dbus.Variant, 0, len(addresses))
		for _, a := range addresses {
			addr, prefix, ok := networkSplitPrefix(a, v6)
			if !ok {
				return nil, fmt.Errorf("invalid address %q", a)
			}
			data = append(data, map[string]dbus.Variant{"address": v(addr), "prefix": v(prefix)})
		}
		out["address-data"] = v(data)
	}
	if g := ip.GetGateway(); g != "" {
		gw := net.ParseIP(g)
		if gw == nil || (gw.To4() == nil) != v6 {
			return nil, fmt.Errorf("invalid gateway %q", g)
		}
		out["gateway"] = v(gw.String())
	}
	if len(ip.GetRoutes()) > 0 {
		routes := make([]map[string]dbus.Variant, 0, len(ip.GetRoutes()))
		for _, r := range ip.GetRoutes() {
			dest, via, _ := strings.Cut(r, " via ")
			addr, prefix, ok := networkSplitPrefix(strings.TrimSpace(dest), v6)
			if !ok {
				return nil, fmt.Errorf("invalid route %q", r)
			}
			route := map[string]dbus.Variant{"dest": v(addr), "prefix": v(prefix)}
			if via = strings.TrimSpace(via); via != "" {
				hop := net.ParseIP(via)
				if hop == nil || (hop.To4() == nil) != v6 {
					return nil, fmt.Errorf("invalid route %q", r)
				}
				route["next-hop"] = v(hop.String())
			}
			routes = append(routes, route)
		}
		out["route-data"] = v(routes)
	}
	if p := ip.GetDnsPriority(); p != 0 {
		out["dns-priority"] = v(p)
	}
	if len(ip.GetDns()) > 0 {
		var dns4 []uint32
		var dns6 [][]byte
		for _, d := range ip.GetDns() {
			addr := net.ParseIP(d)
			if addr == nil || (addr.To4() == nil) != v6 {
				return nil, fmt.Errorf("invalid DNS server %q", d)
			}
			if v6 {
				dns6 = append(dns6, []byte(addr.To16()))
			} else {
				// NetworkManager takes IPv4 addresses as integers in
				// network byte order.
				dns4 = append(dns4, binary.NativeEndian.Uint32(addr.To4()))
			}
		}
		if v6 {
			out["dns"] = v(dns6)
		} else {
			out["dns"] = v(dns4)
		}
	}
	if len(ip.GetDnsSearch()) > 0 {
		for _, d := range ip.GetDnsSearch() {
			if !networkPrintable(d, 253) || strings.ContainsAny(d, " ;") {
				return nil, fmt.Errorf("invalid search domain")
			}
		}
		out["dns-search"] = v(ip.GetDnsSearch())
	}
	if ip.GetIgnoreAutoDns() {
		out["ignore-auto-dns"] = v(true)
	}
	if ip.GetNeverDefault() {
		out["never-default"] = v(true)
	}
	return out, nil
}

// networkSettingsHash is a stable digest of the settings, secrets
// included.
func networkSettingsHash(s nm.Settings) string {
	var lines []string
	for section, props := range s {
		for key, val := range props {
			lines = append(lines, section+"."+key+"="+val.String())
		}
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

func networkFileHash(p string) string {
	if p == "" {
		return ""
	}
	data, err := os.ReadFile(p) //nolint:gosec // path reported by NetworkManager for a profile the agent owns
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// networkCABundle joins the trust anchors a connection names.
func networkCABundle(d *networkDesired) (string, error) {
	names := d.conn.GetIeee8021X().GetCaNames()
	if d.conn.GetVpn() != nil {
		names = d.conn.GetVpn().GetCaNames()
	}
	if len(names) == 0 {
		return "", nil
	}
	var b strings.Builder
	for _, n := range names {
		if !networkAnchorNameRE.MatchString(n) {
			return "", fmt.Errorf("invalid CA certificate name %q", n)
		}
		pemText, ok := d.anchors[strings.ToLower(n)]
		if !ok {
			return "", fmt.Errorf("CA certificate %q is not part of the policy", n)
		}
		rest := []byte(pemText)
		found := false
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				return "", fmt.Errorf("CA certificate %q holds something that is not a certificate", n)
			}
			if _, err := x509.ParseCertificate(block.Bytes); err != nil {
				return "", fmt.Errorf("CA certificate %q cannot be read: %w", n, err)
			}
			b.Write(pem.EncodeToMemory(block))
			found = true
		}
		if !found {
			return "", fmt.Errorf("CA certificate %q holds no certificate", n)
		}
	}
	return b.String(), nil
}

// renderNetworkConf renders the NetworkManager drop-in; empty when
// nothing is set.
func renderNetworkConf(d *pb.NetworkDaemonSettings) ([]byte, error) {
	var b strings.Builder
	var main, device, connectivity, keyfile []string
	if d.NoAutoDefault != nil && d.GetNoAutoDefault() {
		main = append(main, "no-auto-default=*")
	}
	if d.WifiScanRandomMac != nil {
		val := "no"
		if d.GetWifiScanRandomMac() {
			val = "yes"
		}
		device = append(device, "wifi.scan-rand-mac-address="+val)
	}
	if d.ConnectivityCheck != nil {
		connectivity = append(connectivity, fmt.Sprintf("enabled=%t", d.GetConnectivityCheck()))
	}
	if uri := d.GetConnectivityCheckUri(); uri != "" {
		if !networkURLRE.MatchString(uri) {
			return nil, fmt.Errorf("invalid connectivity check URL")
		}
		connectivity = append(connectivity, "uri="+uri)
	}
	if len(d.GetUnmanagedDevices()) > 0 {
		specs := make([]string, 0, len(d.GetUnmanagedDevices()))
		for _, dev := range d.GetUnmanagedDevices() {
			if !networkIfaceGlobRE.MatchString(dev) || dev == "*" {
				return nil, fmt.Errorf("invalid unmanaged device %q", dev)
			}
			specs = append(specs, "interface-name:"+dev)
		}
		keyfile = append(keyfile, "unmanaged-devices="+strings.Join(specs, ";"))
	}
	section := func(name string, lines []string) {
		if len(lines) == 0 {
			return
		}
		b.WriteString("\n[" + name + "]\n")
		b.WriteString(strings.Join(lines, "\n") + "\n")
	}
	section("main", main)
	section("device", device)
	section("connectivity", connectivity)
	section("keyfile", keyfile)
	if b.Len() == 0 {
		return nil, nil
	}
	return []byte(networkConfHeader + b.String()), nil
}

// networkGlobMatch reports whether an interface name matches a pattern
// with * and ?.
func networkGlobMatch(pattern, name string) bool {
	ok, err := path.Match(pattern, name)
	return err == nil && ok
}
