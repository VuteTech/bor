// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/VuteTech/Bor/agent/internal/nm"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// networkSync carries the state of one sync run.
type networkSync struct {
	deps    *NetworkDeps
	state   *NetworkState
	changed bool
	// active maps profile UUID -> its active connection.
	active map[string]*nm.Active
	items  map[string][]*pb.ComplianceItemResult
	// certs are the device certificates of this run, by lower-case name.
	certs map[string]*networkCertFiles
	// plugins are the installed VPN plugins.
	plugins     map[string]bool
	hasFallback bool
}

func (n *networkSync) item(policyID, schema, key string, status pb.ComplianceStatus, msg string) {
	n.items[policyID] = append(n.items[policyID], &pb.ComplianceItemResult{
		SchemaId: schema, Key: key, Status: status, Message: msg,
	})
}

func (n *networkSync) beforeWrite(paths ...string) {
	if n.deps.BeforeWrite != nil {
		n.deps.BeforeWrite(paths...)
	}
}

// SyncNetwork applies the bound network policies and reports the
// compliance of each. With no entries it removes everything the type
// created.
func SyncNetwork(ctx context.Context, deps *NetworkDeps, entries []NetworkEntry) NetworkResult {
	res := NetworkResult{Policies: map[string]NetworkPolicyResult{}}
	all := func(status pb.ComplianceStatus, msg string) NetworkResult {
		for _, e := range entries {
			res.Policies[e.ID] = NetworkPolicyResult{Status: status, Message: msg}
		}
		return res
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Poll <= 0 {
		deps.Poll = time.Second
	}

	if s := LoadNetworkSuspension(deps.SuspendPath, deps.Now()); s != nil {
		return all(pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
			"Enforcement of network policies was suspended on the node until "+s.Until.Format(time.RFC3339))
	}
	if deps.Backend == nil {
		return all(pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE, "NetworkManager is not running on this node")
	}
	if _, err := deps.Backend.Version(); err != nil {
		return all(pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, "Cannot talk to NetworkManager: "+err.Error())
	}

	n := &networkSync{
		deps:    deps,
		state:   LoadNetworkState(deps.StatePath),
		active:  map[string]*nm.Active{},
		items:   map[string][]*pb.ComplianceItemResult{},
		certs:   map[string]*networkCertFiles{},
		plugins: map[string]bool{},
	}
	for _, name := range NetworkVPNPlugins(deps.PluginDirs) {
		n.plugins[name] = true
	}
	n.loadActive()
	plan := compileNetwork(entries)

	n.ensureCertificates(ctx, plan)
	desired := n.applyConnections(ctx, plan)
	// A policy the server holds back keeps what it has on the node.
	for uuid, st := range n.state.Profiles {
		if plan.held[st.PolicyID] {
			desired[uuid] = true
		}
	}
	for id := range plan.held {
		n.item(id, networkItemRollout, "version", pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
			"This version is being tried on other nodes first; the node keeps what it has")
	}
	n.removeStale(desired)
	n.handleUnmanaged(plan, entries, desired)
	if !plan.daemonHeld {
		n.applyDaemon(plan)
	}
	n.reportConflicts(plan, entries)
	n.runFallback(plan)
	res.Fallback = n.hasFallback

	if err := n.saveState(); err != nil {
		log.Printf("network: failed to save the state file: %v", err)
	}
	res.Changed = n.changed
	for _, e := range entries {
		items := n.items[e.ID]
		status, msg := rollupNetworkItems(items)
		res.Policies[e.ID] = NetworkPolicyResult{Status: status, Message: msg, Items: items}
	}
	return res
}

func (n *networkSync) loadActive() {
	actives, err := n.deps.Backend.ActiveConnections()
	if err != nil {
		log.Printf("network: cannot list active connections: %v", err)
		return
	}
	for i := range actives {
		n.active[actives[i].UUID] = &actives[i]
	}
}

func (n *networkSync) saveState() error {
	if n.state.empty() {
		if _, err := os.Stat(n.deps.StatePath); err != nil {
			return nil
		}
		n.beforeWrite(n.deps.StatePath)
		return os.Remove(n.deps.StatePath)
	}
	n.beforeWrite(n.deps.StatePath)
	return n.state.save(n.deps.StatePath)
}

// applyConnections creates or updates the desired profiles and returns
// the set of desired UUIDs.
func (n *networkSync) applyConnections(ctx context.Context, plan *networkPlan) map[string]bool {
	desired := map[string]bool{}
	keys := make([]string, 0, len(plan.connections))
	for k := range plan.connections {
		keys = append(keys, k)
	}
	// VPN profiles first, since Wi-Fi and wired profiles can refer to
	// them, and MACsec last, since it refers to a wired profile.
	rank := func(k string) int {
		switch plan.connections[k].conn.GetKind() {
		case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_VPN, pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_WIREGUARD:
			return 0
		case pb.NetworkConnectionKind_NETWORK_CONNECTION_KIND_MACSEC:
			return 2
		}
		return 1
	}
	sort.Slice(keys, func(i, j int) bool {
		if ri, rj := rank(keys[i]), rank(keys[j]); ri != rj {
			return ri < rj
		}
		return keys[i] < keys[j]
	})
	for _, k := range keys {
		d := plan.connections[k]
		uuid := NetworkUUID(n.deps.NodeID, d.conn.GetName())
		desired[uuid] = true
		status, msg := n.applyConnection(ctx, plan, d, uuid)
		n.item(d.policyID, networkItemConnection, d.conn.GetName(), status, msg)
	}
	return desired
}

func (n *networkSync) caPath(uuid string) string {
	return filepath.Join(n.deps.Dir, "ca-"+uuid+".pem")
}

// writeCA writes the CA bundle of a connection and returns its path,
// empty when the connection names no CA.
func (n *networkSync) writeCA(d *networkDesired, uuid string) (string, error) {
	bundle, err := networkCABundle(d)
	if err != nil {
		return "", err
	}
	p := n.caPath(uuid)
	if bundle == "" {
		if _, serr := os.Stat(p); serr == nil {
			n.beforeWrite(p)
			_ = os.Remove(p)
			n.changed = true
		}
		return "", nil
	}
	if cur, rerr := os.ReadFile(p); rerr == nil && bytes.Equal(cur, []byte(bundle)) { //nolint:gosec // path built from a fixed directory and a UUID
		return p, nil
	}
	if err := os.MkdirAll(n.deps.Dir, 0o755); err != nil { //nolint:gosec // CA certificates are public
		return "", err
	}
	n.beforeWrite(p)
	if err := WriteFileAtomically(p, []byte(bundle)); err != nil {
		return "", err
	}
	if err := os.Chmod(p, 0o644); err != nil { //nolint:gosec // CA certificates are public and read by wpa_supplicant
		return "", err
	}
	n.changed = true
	return p, nil
}

func (n *networkSync) applyConnection(ctx context.Context, plan *networkPlan, d *networkDesired, uuid string) (status pb.ComplianceStatus, message string) {
	const (
		compliant = pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT
		failed    = pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR
	)
	st := n.state.Profiles[uuid]
	if st == nil {
		st = &networkProfileState{}
	}
	ex, err := n.prepare(ctx, plan, d, uuid, st)
	if err != nil {
		if n.state.Profiles[uuid] != nil {
			n.state.Profiles[uuid] = st
		}
		return failed, err.Error()
	}
	caFile := ex.CAFile
	settings, err := buildNetworkSettings(d.conn, uuid, ex, n.deps.Vars)
	if err != nil {
		return failed, err.Error()
	}
	hash := networkSettingsHash(settings)

	path, exists, err := n.deps.Backend.ByUUID(uuid)
	if err != nil {
		return failed, err.Error()
	}
	st.Name = d.conn.GetName()
	st.CAFile = caFile
	st.PolicyID = d.policyID
	st.KeepDays, st.StaleSince = d.conn.GetKeepAfterRemovalDays(), nil

	upToDate := exists && st.Hash == hash && st.File != "" && networkFileHash(st.File) == st.FileHash
	if !upToDate {
		active, isActive := n.active[uuid]
		switch {
		case !exists && networkComesUpAlone(d.conn):
			if st.FailedHash == hash {
				n.state.Profiles[uuid] = st
				return failed, "The connection was not kept (" + st.FailedReason + "). It is tried again when the policy changes."
			}
			if err = n.addConfirm(ctx, settings, uuid); err != nil {
				st.FailedHash, st.FailedReason = hash, err.Error()
				n.state.Profiles[uuid] = st
				return failed, "The connection was not kept: " + err.Error()
			}
			path, _, err = n.deps.Backend.ByUUID(uuid)
			n.loadActive()
		case !exists:
			path, err = n.deps.Backend.Add(settings)
		case isActive && active.Activated:
			if st.FailedHash == hash {
				n.state.Profiles[uuid] = st
				return failed, "The change was rolled back (" + st.FailedReason + "). It is tried again when the policy changes or the connection is not in use."
			}
			err = n.commitConfirm(ctx, path, settings, active)
			if err != nil {
				st.FailedHash, st.FailedReason = hash, err.Error()
				// The profile on the node is the previous one again.
				n.refreshFile(st, path)
				n.state.Profiles[uuid] = st
				return failed, "The change was rolled back: " + err.Error()
			}
		default:
			n.beforeWrite(st.File)
			err = n.deps.Backend.Update(path, settings)
		}
		if err != nil {
			if exists {
				n.state.Profiles[uuid] = st
			}
			return failed, err.Error()
		}
		n.changed = true
		st.Hash, st.FailedHash, st.FailedReason = hash, "", ""
		n.refreshFile(st, path)
	}
	n.state.Profiles[uuid] = st

	return n.connectionCompliance(d, uuid)
}

// refreshFile records where NetworkManager stored the profile and the
// digest of that file.
func (n *networkSync) refreshFile(st *networkProfileState, path dbus.ObjectPath) {
	prof, err := n.deps.Backend.Profile(path)
	if err != nil {
		return
	}
	st.File = prof.Filename
	st.FileHash = networkFileHash(prof.Filename)
}

// commitConfirm changes the profile of the connection in use without
// risking the node's way to the server: NetworkManager takes a
// checkpoint that it rolls back by itself, the profile is updated and
// brought up again, and the checkpoint is only released once the
// server answered through the new configuration.
func (n *networkSync) commitConfirm(ctx context.Context, path dbus.ObjectPath, settings nm.Settings, active *nm.Active) error {
	b := n.deps.Backend
	cp, err := b.CheckpointCreate(networkRollbackSeconds, nm.CheckpointDeleteNewConnections)
	if err != nil {
		return fmt.Errorf("NetworkManager could not take a checkpoint, so the connection in use was left alone: %w", err)
	}
	rollback := func(reason error) error {
		if st := n.state.Profiles[stringUUID(settings)]; st != nil {
			n.beforeWrite(st.File)
		}
		if rerr := b.CheckpointRollback(cp); rerr != nil {
			log.Printf("network: rollback failed, NetworkManager rolls back by itself within %d s: %v", networkRollbackSeconds, rerr)
		}
		return reason
	}
	if st := n.state.Profiles[stringUUID(settings)]; st != nil {
		n.beforeWrite(st.File)
	}
	if err := b.Update(path, settings); err != nil {
		return rollback(err)
	}
	var device dbus.ObjectPath
	if len(active.Devices) > 0 {
		device = active.Devices[0]
	}
	if _, err := b.Activate(path, device); err != nil {
		return rollback(fmt.Errorf("the connection did not come up with the new settings: %w", err))
	}
	if err := n.waitActivated(ctx, active.UUID); err != nil {
		return rollback(err)
	}
	if n.deps.Confirm != nil {
		cctx, cancel := context.WithTimeout(ctx, networkConfirmTimeout)
		err := n.deps.Confirm(cctx)
		cancel()
		if err != nil {
			return rollback(fmt.Errorf("the Bor server could not be reached with the new settings: %w", err))
		}
	}
	if err := b.CheckpointDestroy(cp); err != nil {
		// The change is good; an undestroyed checkpoint would undo it.
		return rollback(fmt.Errorf("could not confirm the change to NetworkManager: %w", err))
	}
	return nil
}

func stringUUID(s nm.Settings) string {
	u, _ := s["connection"]["uuid"].Value().(string)
	return u
}

func (n *networkSync) waitActivated(ctx context.Context, uuid string) error {
	deadline := n.deps.Now().Add(networkActivationTimeout)
	for {
		actives, err := n.deps.Backend.ActiveConnections()
		if err == nil {
			for i := range actives {
				if actives[i].UUID == uuid && actives[i].Activated {
					return nil
				}
			}
		}
		if !n.deps.Now().Before(deadline) {
			return errors.New("the connection did not come up with the new settings")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(n.deps.Poll):
		}
	}
}

// connectionCompliance checks what cannot be enforced: the files a
// profile refers to and whether it is connected.
func (n *networkSync) connectionCompliance(d *networkDesired, uuid string) (status pb.ComplianceStatus, message string) {
	msg := "The profile is in place"
	x := d.conn.GetIeee8021X()
	var refs []struct{ what, path string }
	// A device certificate of the policy was written by the agent.
	if x != nil && x.GetEap() == pb.NetworkEapMethod_NETWORK_EAP_METHOD_TLS && x.GetDeviceCertificate() == "" {
		refs = append(refs, struct{ what, path string }{"client certificate", x.GetClientCert()},
			struct{ what, path string }{"private key", x.GetPrivateKey()})
	}
	if vp := d.conn.GetVpn(); vp != nil && vp.GetDeviceCertificate() == "" {
		// Libreswan names a certificate in its database, not a file.
		for _, ref := range []struct{ what, path string }{
			{"client certificate", vp.GetClientCert()}, {"private key", vp.GetPrivateKey()},
		} {
			if strings.HasPrefix(ref.path, "/") {
				refs = append(refs, ref)
			}
		}
	}
	for _, ref := range refs {
		if strings.HasPrefix(ref.path, "pkcs11:") {
			continue
		}
		if _, err := os.Stat(ref.path); err != nil {
			return pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
				fmt.Sprintf("The %s %s does not exist on the node", ref.what, ref.path)
		}
		if ref.what != "client certificate" {
			continue
		}
		if notAfter, ok := networkCertExpiry(ref.path); ok {
			left := notAfter.Sub(n.deps.Now())
			switch {
			case left <= 0:
				return pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
					"The client certificate expired on " + notAfter.Format("2006-01-02")
			case left < networkCertWarnDays*24*time.Hour:
				msg = "The profile is in place; the client certificate expires on " + notAfter.Format("2006-01-02")
			}
		}
	}
	if d.conn.GetMustBeConnected() {
		if a, ok := n.active[uuid]; !ok || !a.Activated {
			return pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT, "The profile is in place, but the node is not connected with it"
		}
		msg = "The node is connected with the profile"
	}
	return pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, msg
}

// networkCertExpiry reads the expiry date of the first certificate in a
// PEM file.
func networkCertExpiry(p string) (time.Time, bool) {
	data, err := os.ReadFile(p) //nolint:gosec // certificate path set by the administrator's policy
	if err != nil {
		return time.Time{}, false
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return time.Time{}, false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, false
	}
	return cert.NotAfter, true
}

// removeStale deletes the profiles Bor created that no policy asks for
// any more. The profile that carries the default route is kept until
// the node is connected another way, so removing a policy cannot cut
// the node off.
func (n *networkSync) removeStale(desired map[string]bool) {
	for uuid, st := range n.state.Profiles {
		if desired[uuid] {
			continue
		}
		path, exists, err := n.deps.Backend.ByUUID(uuid)
		if err != nil {
			log.Printf("network: stale profile %q: %v", st.Name, err)
			continue
		}
		if exists {
			if a, ok := n.active[uuid]; ok && a.Default {
				log.Printf("network: profile %q is no longer part of a policy but carries the node's connection; it is removed once the node is connected another way", st.Name)
				continue
			}
			if st.KeepDays > 0 {
				now := n.deps.Now()
				if st.StaleSince == nil {
					st.StaleSince = &now
					log.Printf("network: profile %q left its policy; it stays on the node for %d day(s)", st.Name, st.KeepDays)
				}
				if now.Sub(*st.StaleSince) < time.Duration(st.KeepDays)*24*time.Hour {
					continue
				}
			}
			n.beforeWrite(st.File)
			if err := n.deps.Backend.Delete(path); err != nil {
				log.Printf("network: failed to delete profile %q: %v", st.Name, err)
				continue
			}
			n.changed = true
		}
		if st.CAFile != "" {
			n.beforeWrite(st.CAFile)
			_ = os.Remove(st.CAFile)
		}
		for _, f := range st.Files {
			n.beforeWrite(f)
			_ = os.Remove(f)
		}
		delete(n.state.Wireguard, uuid)
		delete(n.state.Profiles, uuid)
	}
	// CA bundles no profile refers to, for example of a profile
	// NetworkManager refused.
	inUse := map[string]bool{}
	for _, st := range n.state.Profiles {
		inUse[st.CAFile] = true
	}
	bundles, _ := filepath.Glob(filepath.Join(n.deps.Dir, "ca-*.pem"))
	for _, b := range bundles {
		if !inUse[b] {
			n.beforeWrite(b)
			_ = os.Remove(b)
		}
	}
	if n.state.empty() {
		// Only removes the directory when it is empty.
		_ = os.Remove(n.deps.Dir)
	}
}

// handleUnmanaged reports or removes the Wi-Fi and wired profiles Bor
// did not create. Profiles NetworkManager generated itself (stored
// outside /etc) are left alone, and so is any profile in use.
func (n *networkSync) handleUnmanaged(plan *networkPlan, entries []NetworkEntry, desired map[string]bool) {
	if plan.unmanaged != pb.NetworkUnmanagedAction_NETWORK_UNMANAGED_ACTION_REPORT &&
		plan.unmanaged != pb.NetworkUnmanagedAction_NETWORK_UNMANAGED_ACTION_REMOVE {
		return
	}
	profiles, err := n.deps.Backend.Profiles()
	if err != nil {
		log.Printf("network: cannot list profiles: %v", err)
		return
	}
	var others []nm.Profile
	for _, p := range profiles {
		if p.Type != nmTypeWifi && p.Type != nmTypeEthernet {
			continue
		}
		if desired[p.UUID] || n.state.Profiles[p.UUID] != nil || !strings.HasPrefix(p.Filename, "/etc/") {
			continue
		}
		others = append(others, p)
	}

	removed, kept := 0, 0
	if plan.unmanaged == pb.NetworkUnmanagedAction_NETWORK_UNMANAGED_ACTION_REMOVE {
		for _, p := range others {
			if _, inUse := n.active[p.UUID]; inUse {
				kept++
				continue
			}
			if err := n.deps.Backend.Delete(p.Path); err != nil {
				log.Printf("network: failed to delete a profile Bor did not create: %v", err)
				kept++
				continue
			}
			removed++
			n.changed = true
		}
		if removed > 0 {
			log.Printf("network: removed %d profile(s) Bor did not create", removed)
		}
	}

	for _, e := range entries {
		switch e.Policy.GetUnmanagedProfiles().GetAction() {
		case pb.NetworkUnmanagedAction_NETWORK_UNMANAGED_ACTION_REPORT:
			// Only the number is reported: the names of private networks
			// stay on the node.
			left := len(others) - removed
			if left > 0 {
				n.item(e.ID, networkItemUnmanaged, "profiles", pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
					fmt.Sprintf("%d Wi-Fi or wired profile(s) on the node were not created by Bor", left))
			} else {
				n.item(e.ID, networkItemUnmanaged, "profiles", pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
					"Every Wi-Fi and wired profile on the node was created by Bor")
			}
		case pb.NetworkUnmanagedAction_NETWORK_UNMANAGED_ACTION_REMOVE:
			msg := "No other Wi-Fi or wired profiles on the node"
			if kept > 0 {
				msg = fmt.Sprintf("%d other profile(s) are in use and are removed once the node is no longer connected with them", kept)
			}
			n.item(e.ID, networkItemUnmanaged, "profiles", pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, msg)
		}
	}
}

// applyDaemon writes or removes the NetworkManager drop-in.
func (n *networkSync) applyDaemon(plan *networkPlan) {
	report := func(status pb.ComplianceStatus, msg string) {
		for _, id := range plan.daemonPolicies {
			n.item(id, networkItemDaemon, "settings", status, msg)
		}
	}
	if plan.daemonConflict != "" {
		report(pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
			"Policies with the same priority disagree about the "+plan.daemonConflict+"; no NetworkManager setting was applied")
		plan.daemon = &pb.NetworkDaemonSettings{}
	}
	// A pattern that matches the interface in use would take the node
	// off the network.
	for _, a := range n.active {
		if !a.Default {
			continue
		}
		for _, dev := range plan.daemon.GetUnmanagedDevices() {
			for _, name := range a.DeviceNames {
				if networkGlobMatch(dev, name) {
					report(pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
						fmt.Sprintf("The unmanaged device %q matches %s, which carries the node's connection; no NetworkManager setting was applied", dev, name))
					return
				}
			}
		}
	}
	want, err := renderNetworkConf(plan.daemon)
	if err != nil {
		report(pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, err.Error())
		return
	}
	cur, rerr := os.ReadFile(n.deps.ConfDropIn)
	switch {
	case want == nil && rerr != nil:
		return // nothing wanted, nothing there
	case want == nil:
		n.beforeWrite(n.deps.ConfDropIn)
		if err := os.Remove(n.deps.ConfDropIn); err != nil {
			log.Printf("network: failed to remove %s: %v", n.deps.ConfDropIn, err)
			return
		}
	case rerr == nil && bytes.Equal(cur, want):
		report(pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, "The NetworkManager settings are in place")
		return
	default:
		n.beforeWrite(n.deps.ConfDropIn)
		if err := os.MkdirAll(filepath.Dir(n.deps.ConfDropIn), 0o755); err != nil { //nolint:gosec // NetworkManager's configuration directory
			report(pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, err.Error())
			return
		}
		if err := WriteFileAtomically(n.deps.ConfDropIn, want); err != nil {
			report(pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, err.Error())
			return
		}
		_ = os.Chmod(n.deps.ConfDropIn, 0o644) //nolint:gosec // NetworkManager configuration is world-readable by convention
	}
	n.changed = true
	if err := n.deps.Backend.ReloadConfig(); err != nil {
		report(pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, "The settings were written, but NetworkManager did not reload them: "+err.Error())
		return
	}
	report(pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, "The NetworkManager settings are in place")
}

// reportConflicts adds the items for connections a policy defines but
// does not get to apply.
func (n *networkSync) reportConflicts(plan *networkPlan, entries []NetworkEntry) {
	display := map[string]string{}
	for _, e := range entries {
		for _, c := range e.Policy.GetConnections() {
			display[e.ID+"|"+strings.ToLower(c.GetName())] = c.GetName()
		}
	}
	for key, ids := range plan.conflicts {
		for _, id := range ids {
			n.item(id, networkItemConnection, display[id+"|"+key], pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
				"Another policy with the same priority defines a connection with this name; neither is applied. Give the bindings different priorities.")
		}
	}
	for id, names := range plan.overridden {
		for _, name := range names {
			n.item(id, networkItemConnection, name, pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE,
				"A policy with a higher priority defines a connection with this name")
		}
	}
}

// rollupNetworkItems derives a policy's status from its items.
func rollupNetworkItems(items []*pb.ComplianceItemResult) (status pb.ComplianceStatus, message string) {
	if len(items) == 0 {
		return pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, "Nothing to apply"
	}
	var errs, bad []string
	applicable := 0
	for _, it := range items {
		switch it.GetStatus() {
		case pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR:
			errs = append(errs, it.GetKey()+": "+it.GetMessage())
			applicable++
		case pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT:
			bad = append(bad, it.GetKey()+": "+it.GetMessage())
			applicable++
		case pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE:
		default:
			applicable++
		}
	}
	switch {
	case len(errs) > 0:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, strings.Join(errs, "; ")
	case len(bad) > 0:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT, strings.Join(bad, "; ")
	case applicable == 0:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE, "Every setting of this policy is overridden by a policy with a higher priority"
	}
	return pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, fmt.Sprintf("%d setting(s) in place", applicable)
}
