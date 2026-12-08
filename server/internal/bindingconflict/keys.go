// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package bindingconflict finds policies that would set the same key to
// different values on the same nodes at the same binding priority. Agents
// apply neither value in that case, so the console warns before a binding
// creates such a state.
package bindingconflict

import (
	"fmt"
	"sort"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/VuteTech/Bor/server/internal/export"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// typeSpec says how the content of one policy type maps to keys. Fields
// are named "Message.field" with the proto names.
type typeSpec struct {
	// skip lists fields that never conflict: values that agents combine
	// (unions, flags any policy can raise, the stricter of two modes) and
	// descriptive text.
	skip []string
	// whole lists fields compared as one value: lists that are a setting
	// rather than a union, and messages taken from one policy as a whole.
	whole []string
	// keyed gives the key of an element of a repeated message field; the
	// elements of two policies with the same key are compared field by
	// field.
	keyed map[string]func(protoreflect.Message) string
	// custom replaces the generic walk.
	custom func(proto.Message) map[string]string
}

func strField(m protoreflect.Message, name string) string {
	fd := m.Descriptor().Fields().ByName(protoreflect.Name(name))
	if fd == nil {
		return ""
	}
	return m.Get(fd).String()
}

func byField(names ...string) func(protoreflect.Message) string {
	return func(m protoreflect.Message) string {
		parts := make([]string, 0, len(names))
		for _, n := range names {
			if v := strField(m, n); v != "" {
				parts = append(parts, v)
			}
		}
		return strings.Join(parts, "/")
	}
}

func scopedName(m protoreflect.Message) string {
	name := strField(m, "name")
	fd := m.Descriptor().Fields().ByName("scope")
	if fd != nil && m.Get(fd).Enum() == protoreflect.EnumNumber(pb.SystemdScope_SYSTEMD_SCOPE_GLOBAL) {
		return "user/" + name
	}
	return name
}

// specs holds the types with their own rules. A type that is absent has
// no key extraction: see Keys.
var specs = map[string]typeSpec{
	"Firefox":     {},
	"Thunderbird": {},
	"Chrome":      {},
	"Edge":        {},
	"Dconf": {
		keyed: map[string]func(protoreflect.Message) string{
			"DConfPolicy.entries": byField("schema_id", "path", "key"),
		},
	},
	"Kconfig": {
		skip:  []string{"KConfigPolicy.unix_groups", "KConfigPolicy.file_immutable_kdeglobals", "KonsoleProfile.set_default", "KonsoleProfile.lock"},
		whole: []string{"KConfigPolicy.layout"},
	},
	"Package": {
		skip: []string{"PackagePolicy.update_cache", "PackagePolicy.allow_downgrade", "RepositoryEntry.name", "PackageEntry.optional"},
		keyed: map[string]func(protoreflect.Message) string{
			"PackagePolicy.repositories": byField("id"),
			"PackagePolicy.packages":     byField("name"),
		},
	},
	"Flatpak": {
		skip: []string{
			"FlatpakPolicy.auto_update", "FlatpakPolicy.uninstall_unused", "FlatpakPolicy.remove_unmanaged_remotes",
			"FlatpakPolicy.remove_unlisted_apps", "FlatpakPolicy.ensure_flatpak_installed",
			"FlatpakPolicy.restrict_local_admin_changes", "FlatpakPolicy.report_os_info",
			"FlatpakRemoteEntry.title", "FlatpakRemoteEntry.comment", "FlatpakRemoteEntry.homepage",
			"FlatpakAppEntry.display_name", "FlatpakAppEntry.optional",
		},
		whole: []string{"FlatpakRemoteEntry.filter_refs"},
		keyed: map[string]func(protoreflect.Message) string{
			"FlatpakPolicy.remotes": byField("name"),
			"FlatpakPolicy.apps": func(m protoreflect.Message) string {
				id := strField(m, "app_id")
				if m.Get(m.Descriptor().Fields().ByName("scope")).Enum() == protoreflect.EnumNumber(pb.FlatpakScope_FLATPAK_SCOPE_USER) {
					return id + " (user)"
				}
				return id
			},
		},
	},
	"Firewalld": {custom: firewalldKeys},
	"DiskEncryption": {
		skip: []string{
			"DiskEncryptionPolicy.require_encryption", "DiskEncryptionPolicy.require_tpm2",
			"DiskEncryptionPolicy.require_secure_boot", "RecoveryKeyPolicy.escrow",
			"RecoveryKeyPolicy.rotation_interval_days",
		},
		whole: []string{
			"DiskEncryptionPolicy.mountpoints", "DiskEncryptionPolicy.allowed_ciphers",
			"DiskEncryptionPolicy.tpm2", "DiskEncryptionPolicy.tang",
		},
	},
	"Updates": {custom: updatesKeys},
	// Session rules of every policy apply together.
	"SessionAccess": {skip: []string{"SessionAccessPolicy.enforce_pam", "SessionAccessPolicy.include_ssh"}},
	"CryptoPolicy":  {},
	"SshServer": {
		skip: []string{"SshServerPolicy.replace_weak_host_keys"},
		whole: []string{
			"SshServerPolicy.kex_algorithms", "SshServerPolicy.ciphers", "SshServerPolicy.macs",
			"SshServerPolicy.host_key_algorithms", "SshServerPolicy.pubkey_accepted_algorithms",
			"SshServerPolicy.authentication_methods", "SshServerPolicy.allow_groups",
			"SshServerPolicy.trusted_user_ca_keys", "SshServerPolicy.revoked_keys",
		},
	},
	"Systemd": {
		skip: []string{
			"SystemdPolicy.write_presets", "SystemdUnit.enablement", "SystemdUnit.activity",
			"SystemdUnit.restart_on_change", "SystemdUnit.require_last_run_success",
			"SystemdUnit.description", "SystemdUnit.name", "SystemdUnit.scope",
			"SystemdDirective.section", "SystemdDirective.key",
		},
		whole: []string{"SystemdDropIn.timer", "SystemdPolicy.tasks", "SystemdDirective.values"},
		keyed: map[string]func(protoreflect.Message) string{
			"SystemdPolicy.units": scopedName,
			"SystemdPolicy.tasks": scopedName,
			"SystemdDropIn.raw":   byField("section", "key"),
		},
	},
	"Selinux": {
		skip: []string{
			"SelinuxPolicy.mode", "SelinuxPolicy.require_active", "SelinuxPolicy.prepare_disabled_nodes",
			"SelinuxBoolean.description", "SelinuxCustomModule.description", "SelinuxFileContext.restorecon",
		},
		keyed: map[string]func(protoreflect.Message) string{
			"SelinuxPolicy.booleans":       byField("name"),
			"SelinuxPolicy.modules":        byField("name"),
			"SelinuxPolicy.custom_modules": byField("name"),
			"SelinuxPolicy.file_contexts":  byField("path_regex"),
			"SelinuxPolicy.logins":         byField("login"),
		},
	},
	"Apparmor": {
		skip: []string{
			"ApparmorPolicy.require_enabled", "ApparmorPolicy.ensure_service",
			"ApparmorPolicy.restrict_unprivileged_userns", "ApparmorPolicy.restrict_unprivileged_unconfined",
			"ApparmorCustomProfile.description",
		},
		keyed: map[string]func(protoreflect.Message) string{
			"ApparmorPolicy.custom_profiles": byField("name"),
			"ApparmorPolicy.local_overrides": byField("profile_file"),
		},
	},
	"Polkit": {custom: polkitKeys},
	"Network": {
		skip:  []string{"NetworkPolicy.hold", "NetworkPolicy.rollout", "NetworkPolicy.unmanaged_profiles"},
		whole: []string{"NetworkPolicy.connections", "NetworkDaemonSettings.unmanaged_devices"},
		keyed: map[string]func(protoreflect.Message) string{
			"NetworkPolicy.connections": func(m protoreflect.Message) string { return strings.ToLower(strField(m, "name")) },
		},
	},
	"Portals": {custom: portalsKeys},
}

// updatesKeys returns the settings of a Software updates policy that
// agents take from one policy: the schedule as a whole, the firmware
// refresh switch and the reboot rule. Of two reboot rules the one that
// reboots more wins, so a rule only competes with rules of the same kind;
// the mode, holds and the remaining switches are combined.
func updatesKeys(msg proto.Message) map[string]string {
	out := map[string]string{}
	p, ok := msg.(*pb.UpdatesPolicy)
	if !ok {
		return out
	}
	if s := p.GetSchedule(); s.GetOnCalendar() != "" {
		out["schedule"] = canonical(s.ProtoReflect())
	}
	if r := p.GetReboot(); r.GetPolicy() != pb.UpdatesRebootPolicy_UPDATES_REBOOT_UNSPECIFIED {
		kind := strings.ToLower(strings.TrimPrefix(r.GetPolicy().String(), "UPDATES_REBOOT_"))
		out["reboot ("+strings.ReplaceAll(kind, "_", " ")+")"] = canonical(r.ProtoReflect())
	}
	if fw := p.GetFirmware(); fw != nil && fw.RefreshMetadata != nil {
		out["firmware.refresh_metadata"] = fmt.Sprint(fw.GetRefreshMetadata())
	}
	return out
}

// Keys returns what a policy sets as a map of key to a canonical value.
// The second result is false when the type has no key extraction or the
// content cannot be read; callers then only know that both policies are
// of the same type.
func Keys(policyType, content string) (map[string]string, bool) {
	spec, known := specs[policyType]
	msg := export.NewContentMessage(policyType)
	if !known || msg == nil {
		return nil, false
	}
	if strings.TrimSpace(content) == "" {
		content = "{}"
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(content), msg); err != nil {
		return nil, false
	}
	if spec.custom != nil {
		return spec.custom(msg), true
	}
	w := walker{out: map[string]string{}, skip: toSet(spec.skip), whole: toSet(spec.whole), keyed: spec.keyed}
	w.message("", msg.ProtoReflect())
	return w.out, true
}

// Differing returns the keys both maps hold with different values, sorted.
func Differing(a, b map[string]string) []string {
	var keys []string
	for k, va := range a {
		if vb, ok := b[k]; ok && va != vb {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func toSet(names []string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	return set
}

type walker struct {
	out   map[string]string
	skip  map[string]bool
	whole map[string]bool
	keyed map[string]func(protoreflect.Message) string
}

func canonical(m protoreflect.Message) string {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(m.Interface())
	if err != nil {
		return ""
	}
	return string(raw)
}

// fieldLabel names a field the way administrators know it: the proto
// name, or the JSON name where the schema sets its own (the browser
// types use the vendor's policy names).
func fieldLabel(fd protoreflect.FieldDescriptor) string {
	name := string(fd.Name())
	if fd.HasJSONName() && fd.JSONName() != lowerCamel(name) {
		return fd.JSONName()
	}
	return name
}

// lowerCamel is the JSON name protoc derives from a proto field name.
func lowerCamel(name string) string {
	var b strings.Builder
	upper := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '_':
			upper = true
		case upper && c >= 'a' && c <= 'z':
			b.WriteByte(c - 'a' + 'A')
			upper = false
		default:
			b.WriteByte(c)
			upper = false
		}
	}
	return b.String()
}

func join(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}

func (w *walker) message(prefix string, m protoreflect.Message) {
	if strings.HasPrefix(string(m.Descriptor().FullName()), "google.protobuf.") {
		// Free-form JSON values are compared as a whole.
		if prefix != "" {
			w.out[prefix] = canonical(m)
		}
		return
	}
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		id := string(fd.ContainingMessage().Name()) + "." + string(fd.Name())
		if w.skip[id] {
			return true
		}
		path := join(prefix, fieldLabel(fd))
		switch {
		case fd.IsMap():
			v.Map().Range(func(k protoreflect.MapKey, mv protoreflect.Value) bool {
				kp := path + "." + k.String()
				if fd.MapValue().Message() != nil {
					w.message(kp, mv.Message())
				} else {
					w.out[kp] = mv.String()
				}
				return true
			})
		case fd.IsList():
			w.list(id, path, fd, v.List())
		case fd.Message() != nil:
			if w.whole[id] {
				w.out[path] = canonical(v.Message())
			} else {
				w.message(path, v.Message())
			}
		default:
			w.out[path] = v.String()
		}
		return true
	})
}

func (w *walker) list(id, path string, fd protoreflect.FieldDescriptor, l protoreflect.List) {
	keyOf := w.keyed[id]
	switch {
	case keyOf != nil:
		for i := 0; i < l.Len(); i++ {
			el := l.Get(i).Message()
			key := keyOf(el)
			if key == "" {
				continue
			}
			kp := path + "[" + key + "]"
			if w.whole[id] {
				w.out[kp] = canonical(el)
			} else {
				w.message(kp, el)
			}
		}
	case w.whole[id]:
		parts := make([]string, 0, l.Len())
		for i := 0; i < l.Len(); i++ {
			if fd.Message() != nil {
				parts = append(parts, canonical(l.Get(i).Message()))
			} else {
				parts = append(parts, l.Get(i).String())
			}
		}
		w.out[path] = strings.Join(parts, "\x00")
	}
	// Any other list is a union across policies and cannot conflict.
}

// firewalldKeys: only the zone target is a single value; services, ports
// and rules of every policy apply together. Policies for different zones
// do not meet.
func firewalldKeys(msg proto.Message) map[string]string {
	p, ok := msg.(*pb.FirewalldPolicy)
	out := map[string]string{}
	if !ok {
		return out
	}
	if t := p.GetTarget(); t != "" && t != "default" {
		zone := p.GetZone()
		if zone == "" {
			zone = "default zone"
		}
		out["zone "+zone+" target"] = t
	}
	return out
}

// polkitKeys maps every action a policy has a rule for to that rule
// without its action list. Rule files of equal priority are read in an
// order nobody chose, so two different rules for one action conflict.
func polkitKeys(msg proto.Message) map[string]string {
	p, ok := msg.(*pb.PolkitPolicy)
	out := map[string]string{}
	if !ok {
		return out
	}
	for _, r := range p.GetRules() {
		rest, _ := proto.Clone(r).(*pb.PolkitRule)
		rest.ActionIds, rest.ActionPrefixes, rest.Description = nil, nil, ""
		val := canonical(rest.ProtoReflect())
		for _, id := range r.GetActionIds() {
			if _, seen := out["action "+id]; !seen {
				out["action "+id] = val
			}
		}
		for _, prefix := range r.GetActionPrefixes() {
			if _, seen := out["actions "+prefix+"*"]; !seen {
				out["actions "+prefix+"*"] = val
			}
		}
	}
	return out
}

// portalsKeys maps every application and permission pair to its decision,
// and the lockdown switches to their values.
func portalsKeys(msg proto.Message) map[string]string {
	p, ok := msg.(*pb.PortalsPolicy)
	out := map[string]string{}
	if !ok {
		return out
	}
	for _, r := range p.GetRules() {
		perm := strings.ToLower(strings.TrimPrefix(r.GetPermission().String(), "PORTAL_PERMISSION_"))
		for _, app := range r.GetAppIds() {
			out[fmt.Sprintf("%s %s", app, perm)] = r.GetDecision().String()
		}
	}
	if l := p.GetLockdown(); l != nil {
		w := walker{out: out}
		w.message("lockdown", l.ProtoReflect())
	}
	return out
}
