// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/pkg/ext"
)

const (
	helpdesk     = "dddddddd-0000-0000-0000-000000000001"
	helpdeskRole = "dddddddd-0000-0000-0000-000000000002"
	centralAdmin = "dddddddd-0000-0000-0000-000000000003" // the id at the other server
	localAdmin   = "eeeeeeee-0000-0000-0000-000000000001"
	person       = "eeeeeeee-0000-0000-0000-000000000002"
)

func accessSet() *ext.SharedSet {
	return &ext.SharedSet{
		Groups: []ext.SharedNodeGroup{{ID: groupA, Name: "Laptops"}},
		UserGroups: []ext.SharedUserGroup{{ID: helpdesk, Name: "Helpdesk", DirectoryGroups: []string{"it-helpdesk"},
			Assignments: []ext.SharedAssignment{{RoleID: helpdeskRole}, {RoleID: centralAdmin, NodeGroupID: groupA, NodeGroupName: "Laptops"}}}},
		Roles: []ext.SharedRole{
			{ID: helpdeskRole, Name: "Helper", Permissions: []string{"node:view", "secret:view"}},
			{ID: centralAdmin, Name: models.RoleOrgAdmin, BuiltIn: true},
		},
	}
}

func (d *sharedDB) bindings(userID string) []models.EffectiveBinding {
	d.Helper()
	out, err := NewUserRoleBindingRepository(d.db).ListEffectiveBindings(context.Background(), userID)
	if err != nil {
		d.Fatal(err)
	}
	return out
}

func newAccessDB(t *testing.T) *sharedDB {
	d := newSharedDB(t)
	for id, name := range map[string]string{localAdmin: "admin", person: "person"} {
		d.exec(`INSERT INTO users (id, username, password_hash, email, full_name, source) VALUES ($1, $2, '', '', '', 'local')`, id, name)
	}
	d.exec(`INSERT INTO user_role_bindings (user_id, role_id, scope_type) SELECT $1, id, 'global' FROM roles WHERE name = 'Super Admin'`, localAdmin)
	return d
}

func TestSharedAccess(t *testing.T) {
	d := newAccessDB(t)
	if res := d.apply(accessSet()); len(res.Problems) != 0 {
		t.Fatalf("problems: %+v", res.Problems)
	}
	if res := d.apply(accessSet()); len(res.Changes)+len(res.Problems) != 0 {
		t.Fatalf("again: %+v", res)
	}
	d.exec(`INSERT INTO user_group_members (group_id, user_id) VALUES ($1, $2)`, helpdesk, person)
	got := d.bindings(person)
	if len(got) != 2 || slices.ContainsFunc(got, func(b models.EffectiveBinding) bool { return !b.Central || !b.Restricted }) {
		t.Fatalf("bindings of a member: %+v", got)
	}
	if id := d.value(`SELECT id FROM roles WHERE name = 'Org Admin'`); !slices.ContainsFunc(got, func(b models.EffectiveBinding) bool {
		return b.RoleID == id && b.ScopeID != nil && *b.ScopeID == groupA
	}) {
		t.Errorf("the built-in role of this server is not used: %+v", got)
	}

	// A role of the central server that this one assigns itself, and a
	// local role in a central group: the central server can change both.
	d.exec(`INSERT INTO user_role_bindings (user_id, role_id, scope_type) VALUES ($1, $2, 'global')`, localAdmin, helpdeskRole)
	d.exec(`INSERT INTO user_group_role_bindings (group_id, role_id, scope_type) SELECT $1, id, 'global' FROM roles WHERE name = 'Super Admin'`, helpdesk)
	for _, b := range append(d.bindings(localAdmin), d.bindings(person)...) {
		if super := b.RoleID == d.value(`SELECT id FROM roles WHERE name = 'Super Admin'`); b.Restricted != (!super || len(d.bindings(person)) == 3 && b.Central) {
			t.Errorf("restricted = %v: %+v", b.Restricted, b)
		}
	}
	d.exec(`INSERT INTO agent_settings (key, value) VALUES ($1, 'true')`, CentralSensitiveAccessKey)
	if slices.ContainsFunc(d.bindings(person), func(b models.EffectiveBinding) bool { return b.Restricted || !b.Central }) {
		t.Errorf("after allowing it: %+v", d.bindings(person))
	}
	d.exec(`DELETE FROM agent_settings WHERE key = $1`, CentralSensitiveAccessKey)

	// On its own, the server keeps everything, also the restriction.
	if _, err := d.repo.Release(context.Background(), sharedOwner); err != nil {
		t.Fatal(err)
	}
	if got := d.bindings(person); len(got) != 3 || !got[0].Restricted || !got[1].Restricted || !got[2].Restricted {
		t.Errorf("after leaving: %+v", got)
	}
	if n := d.value(`SELECT (SELECT COUNT(*) FROM roles WHERE managed_by <> '') + (SELECT COUNT(*) FROM user_groups WHERE shared_by <> '')
		+ (SELECT COUNT(*) FROM user_group_role_bindings WHERE managed_by <> '')`); n != "0" {
		t.Errorf("%s objects are still managed", n)
	}

	// Joined again, then nothing is shared any more. What this server
	// itself assigned stays.
	d.apply(accessSet())
	d.apply(&ext.SharedSet{})
	if got := d.bindings(person); len(got) != 1 {
		t.Errorf("after withdrawing: %+v", got)
	}
	if got := d.value(`SELECT shared_by || array_length(directory_groups, 1) FROM user_groups WHERE id = $1`, helpdesk); got != "-" {
		t.Errorf("the group is still filled by a directory: %q", got)
	}
}

func TestSharedAccessProblems(t *testing.T) {
	d := newAccessDB(t)
	d.exec(`INSERT INTO user_groups (name) VALUES ('Helpdesk')`)
	d.exec(`INSERT INTO roles (name) VALUES ('Helper')`)
	set := accessSet()
	set.Groups = nil
	set.Roles[0].Permissions = append(set.Roles[0].Permissions, "future:thing")
	set.Roles = append(set.Roles, ext.SharedRole{ID: groupB, Name: "Future", BuiltIn: true}, ext.SharedRole{ID: policyA, Name: models.RoleSuperAdmin})
	set.UserGroups[0].Assignments = append(set.UserGroups[0].Assignments, ext.SharedAssignment{RoleID: groupB}, ext.SharedAssignment{RoleID: policyA})
	res := d.apply(set)
	all := ""
	for _, p := range res.Problems {
		all += p.Kind + ": " + p.Message + "\n"
	}
	for _, want := range []string{"role: the name is taken", "user_group: the name is taken", "future:thing", `node group "Laptops" is left out`, "does not have the role"} {
		if !strings.Contains(all, want) {
			t.Errorf("no problem %q in:\n%s", want, all)
		}
	}
	// Only the role that can be applied is assigned; nothing pretends to
	// be a built-in role.
	if got := d.value(`SELECT string_agg(r.name, ',') FROM user_group_role_bindings b JOIN roles r ON r.id = b.role_id`); got != "Helper (dddddddd)" {
		t.Errorf("assigned: %s", got)
	}
	if got := d.value(`SELECT COUNT(*) FROM roles WHERE name LIKE 'Super Admin%'`); got != "1" {
		t.Errorf("%s roles are called Super Admin", got)
	}
}

func TestBlockedIdentities(t *testing.T) {
	d := newAccessDB(t)
	for id, subject := range map[string]string{localAdmin: "a", person: "p"} {
		d.exec(`INSERT INTO user_external_identities (provider, subject, user_id) VALUES ('oidc:https://idp.example', $1, $2)`, subject, id)
	}
	// The central server, where both are disabled.
	d.exec(`UPDATE users SET enabled = FALSE`)
	set, err := d.repo.Export(context.Background(), nil, nil)
	if err != nil || len(set.BlockedIdentities) != 2 || strings.Contains(strings.Join(set.BlockedIdentities, ""), "idp") {
		t.Fatalf("exported %+v, %v", set, err)
	}
	d.exec(`UPDATE users SET enabled = TRUE`)

	res := d.apply(set)
	if got := d.value(`SELECT string_agg(username || ' ' || enabled || ' ' || disabled_by, ',' ORDER BY username) FROM users`); got != "admin true ,person false test" {
		t.Errorf("accounts: %s", got)
	}
	if len(res.Problems) != 1 || res.Problems[0].Kind != ext.SharedKindUser {
		t.Errorf("the last Super Admin: %+v", res.Problems)
	}
	users := NewUserRepository(d.db)
	if blocked, err := users.IsBlocked(context.Background(), person); err != nil || !blocked {
		t.Errorf("blocked: %v, %v", blocked, err)
	}
	d.apply(&ext.SharedSet{})
	if d.value(`SELECT enabled::text || disabled_by FROM users WHERE id = $1`, person) != "true" {
		t.Error("the account is not enabled again")
	}

	// Somebody here disables the account as well: it stays so.
	d.apply(set)
	off := false
	if err := users.Update(context.Background(), person, &models.UpdateUserRequest{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	d.apply(&ext.SharedSet{})
	if d.value(`SELECT enabled FROM users WHERE id = $1`, person) != "false" {
		t.Error("an account that was disabled here got enabled")
	}
}

func TestLinkDirectory(t *testing.T) {
	d := newAccessDB(t)
	ctx := context.Background()
	repo := NewExternalIdentityRepository(d.db)
	link := func(entry, user string) {
		t.Helper()
		if err := repo.LinkDirectory(ctx, entry, user); err != nil {
			t.Fatal(err)
		}
	}
	links := func() string {
		return d.value(`SELECT string_agg(i.subject || '=' || u.username, ',' ORDER BY i.subject) FROM user_external_identities i JOIN users u ON u.id = i.user_id`)
	}
	link("entryuuid:1", person)
	link("entryuuid:1", person)
	d.exec(`INSERT INTO user_external_identities (provider, subject, user_id) VALUES ('oidc:https://idp.example', 'p', $1)`, person)
	// The name was given to somebody else in the directory.
	link("entryuuid:2", person)
	if got := links(); got != "entryuuid:2=person,p=person" {
		t.Errorf("after another entry got the name: %s", got)
	}
	// The entry got the name of another account.
	link("entryuuid:2", localAdmin)
	if got := links(); got != "entryuuid:2=admin,p=person" {
		t.Errorf("after the entry was renamed: %s", got)
	}
	// Renaming the entry does not open a disabled account again.
	d.exec(`UPDATE users SET enabled = FALSE WHERE id = $1`, localAdmin)
	if err := repo.LinkDirectory(ctx, "entryuuid:2", person); !errors.Is(err, ErrIdentityDisabled) {
		t.Errorf("a disabled entry under another name: %v", err)
	}
	if got := links(); got != "entryuuid:2=admin,p=person" {
		t.Errorf("after it was refused: %s", got)
	}
}
