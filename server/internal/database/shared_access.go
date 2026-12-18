// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/lib/pq"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/pkg/ext"
)

// identityHash is what servers compare external identities by, so that they
// do not have to tell each other whose they are.
const identityHash = `encode(sha256(convert_to(i.provider || chr(10) || i.subject, 'UTF8')), 'hex')`

// exportAccess adds the user groups with what they are allowed, and the
// identities whose accounts are disabled here.
func exportAccess(ctx context.Context, tx *sql.Tx, set *ext.SharedSet, groupIDs []string) error {
	index := map[string]int{}
	err := each(ctx, tx, func(rows *sql.Rows) error {
		var g ext.SharedUserGroup
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, pq.Array(&g.DirectoryGroups)); err != nil {
			return err
		}
		index[g.ID] = len(set.UserGroups)
		set.UserGroups = append(set.UserGroups, g)
		return nil
	}, `SELECT id, name, description, directory_groups FROM user_groups
		WHERE id = ANY($1::uuid[]) AND shared_by = '' ORDER BY id`, pq.Array(groupIDs))
	if err != nil {
		return fmt.Errorf("failed to export user groups: %w", err)
	}
	var roleIDs []string
	err = each(ctx, tx, func(rows *sql.Rows) error {
		var groupID string
		var a ext.SharedAssignment
		if scanErr := rows.Scan(&groupID, &a.RoleID, &a.NodeGroupID, &a.NodeGroupName); scanErr != nil {
			return scanErr
		}
		i, ok := index[groupID]
		if !ok {
			return nil
		}
		set.UserGroups[i].Assignments = append(set.UserGroups[i].Assignments, a)
		if !slices.Contains(roleIDs, a.RoleID) {
			roleIDs = append(roleIDs, a.RoleID)
		}
		return nil
	}, `SELECT DISTINCT b.group_id, b.role_id, COALESCE(b.scope_id::text, ''), COALESCE(n.name, '')
		FROM user_group_role_bindings b LEFT JOIN node_groups n ON n.id = b.scope_id
		WHERE b.group_id = ANY($1::uuid[]) ORDER BY 1, 2, 3`, pq.Array(groupIDs))
	if err != nil {
		return fmt.Errorf("failed to export role assignments: %w", err)
	}
	err = each(ctx, tx, func(rows *sql.Rows) error {
		var r ext.SharedRole
		if scanErr := rows.Scan(&r.ID, &r.Name, &r.Description, pq.Array(&r.Permissions)); scanErr != nil {
			return scanErr
		}
		if r.BuiltIn = models.IsBuiltInRole(r.Name); r.BuiltIn {
			r.Description, r.Permissions = "", nil // those of the other server count
		}
		set.Roles = append(set.Roles, r)
		return nil
	}, `SELECT r.id, r.name, COALESCE(r.description, ''), ARRAY(SELECT p.resource || ':' || p.action
			FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id WHERE rp.role_id = r.id ORDER BY 1)
		FROM roles r WHERE r.id = ANY($1::uuid[]) ORDER BY r.id`, pq.Array(roleIDs))
	if err != nil {
		return fmt.Errorf("failed to export roles: %w", err)
	}
	err = each(ctx, tx, func(rows *sql.Rows) error {
		var hash string
		scanErr := rows.Scan(&hash)
		set.BlockedIdentities = append(set.BlockedIdentities, hash)
		return scanErr
	}, `SELECT DISTINCT `+identityHash+` FROM user_external_identities i JOIN users u ON u.id = i.user_id
		WHERE NOT u.enabled ORDER BY 1`)
	if err != nil {
		return fmt.Errorf("failed to export disabled identities: %w", err)
	}
	return nil
}

// access applies user groups, roles and disabled identities.
func (a *sharedApply) access(ctx context.Context, set *ext.SharedSet) error {
	roles, err := a.roles(ctx, set.Roles)
	if err != nil {
		return err
	}
	if err := a.userGroups(ctx, set.UserGroups); err != nil {
		return err
	}
	if err := a.assignments(ctx, set, roles); err != nil {
		return err
	}
	if err := a.withdrawAccess(ctx, set); err != nil {
		return err
	}
	return a.blocked(ctx, set.BlockedIdentities)
}

// named is a row of a table whose names are unique.
type named struct {
	name, description, owner, extra string
}

// freeNames finds out what shared objects are to be called here. Names are
// unique, so it makes room where an object that is withdrawn or renamed
// still has the name, and leaves the name to a local one.
func (a *sharedApply) freeNames(ctx context.Context, table, kind string, have map[string]named, want map[string]string) (map[string]string, error) {
	byName := map[string]string{}
	for id, h := range have {
		byName[h.name] = id
	}
	names := map[string]string{}
	var rename []string
	for id, name := range want {
		names[id] = name
		if other, taken := byName[name]; taken && other != id {
			_, shared := want[other]
			if shared || have[other].owner == a.owner {
				rename = append(rename, other)
			} else {
				names[id] = uniqueName(name, id)
				a.result.Problems = append(a.result.Problems, ext.SharedProblem{Kind: kind, ID: id, Name: name,
					Message: fmt.Sprintf("the name is taken, so it is called %q here", names[id])})
			}
		}
	}
	for _, id := range rename {
		if _, err := a.tx.ExecContext(ctx, `UPDATE `+table+` SET name = $2 WHERE id = $1`, id, uniqueName(have[id].name, id)); err != nil { //nolint:gosec // G202: constant table names
			return nil, err
		}
		h := have[id]
		h.name = uniqueName(h.name, id)
		have[id] = h
	}
	return names, nil
}

// roles applies roles and returns the local id of each one that can be
// assigned.
func (a *sharedApply) roles(ctx context.Context, roles []ext.SharedRole) (map[string]string, error) {
	have := map[string]named{}
	builtIn := map[string]string{}
	err := each(ctx, a.tx, func(rows *sql.Rows) error {
		var id string
		var r named
		var perms []string
		if err := rows.Scan(&id, &r.name, &r.description, &r.owner, pq.Array(&perms)); err != nil {
			return err
		}
		r.extra = fmt.Sprint(perms)
		have[id] = r
		if models.IsBuiltInRole(r.name) {
			builtIn[r.name] = id
		}
		return nil
	}, `SELECT r.id, r.name, COALESCE(r.description, ''), r.managed_by, ARRAY(SELECT p.resource || ':' || p.action
		FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id WHERE rp.role_id = r.id ORDER BY 1) FROM roles r`)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	err = each(ctx, a.tx, func(rows *sql.Rows) error {
		var key string
		scanErr := rows.Scan(&key)
		known[key] = true
		return scanErr
	}, `SELECT resource || ':' || action FROM permissions`)
	if err != nil {
		return nil, err
	}

	local := map[string]string{}
	want := map[string]string{}
	for i := range roles {
		r := &roles[i]
		switch id, exists := builtIn[r.Name]; {
		case !r.BuiltIn && !models.IsBuiltInRole(r.Name):
			want[r.ID] = r.Name
		case r.BuiltIn && exists:
			local[r.ID] = id
		default:
			a.result.Problems = append(a.result.Problems, ext.SharedProblem{Kind: ext.SharedKindRole, ID: r.ID, Name: r.Name,
				Message: "this version of the server does not have the role; update it"})
		}
	}
	names, err := a.freeNames(ctx, "roles", ext.SharedKindRole, have, want)
	if err != nil {
		return nil, err
	}
	for i := range roles {
		r := &roles[i]
		name, ok := names[r.ID]
		if !ok {
			continue
		}
		local[r.ID] = r.ID
		perms := []string{}
		for _, p := range r.Permissions {
			if known[p] {
				perms = append(perms, p)
				continue
			}
			a.result.Problems = append(a.result.Problems, ext.SharedProblem{Kind: ext.SharedKindRole, ID: r.ID, Name: name,
				Message: fmt.Sprintf("this server does not know the permission %s; the role is without it", p)})
		}
		slices.Sort(perms)
		cur, exists := have[r.ID]
		now := named{name, r.Description, a.owner, fmt.Sprint(perms)}
		if exists && cur == now {
			continue
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO roles (id, name, description, managed_by, central) VALUES ($1, $2, $3, $4, TRUE)
			ON CONFLICT (id) DO UPDATE SET name = $2, description = $3, managed_by = $4, central = TRUE, updated_at = NOW()`,
			r.ID, name, r.Description, a.owner); err != nil {
			return nil, err
		}
		if _, err := a.tx.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id = $1`, r.ID); err != nil {
			return nil, err
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO role_permissions (role_id, permission_id)
			SELECT $1, id FROM permissions WHERE resource || ':' || action = ANY($2)`, r.ID, pq.Array(perms)); err != nil {
			return nil, err
		}
		a.changed("role", createdOr(exists), r.ID, name)
	}
	return local, nil
}

func createdOr(exists bool) string {
	if exists {
		return "updated"
	}
	return "created"
}

func (a *sharedApply) userGroups(ctx context.Context, groups []ext.SharedUserGroup) error {
	have := map[string]named{}
	err := each(ctx, a.tx, func(rows *sql.Rows) error {
		var id string
		var g named
		var directory []string
		if err := rows.Scan(&id, &g.name, &g.description, &g.owner, pq.Array(&directory)); err != nil {
			return err
		}
		g.extra = fmt.Sprintf("%q", directory)
		have[id] = g
		return nil
	}, `SELECT id, name, description, shared_by, directory_groups FROM user_groups`)
	if err != nil {
		return err
	}
	want := map[string]string{}
	for i := range groups {
		want[groups[i].ID] = groups[i].Name
	}
	names, err := a.freeNames(ctx, "user_groups", ext.SharedKindUserGroup, have, want)
	if err != nil {
		return err
	}
	for i := range groups {
		g := &groups[i]
		directory := append([]string{}, g.DirectoryGroups...)
		cur, exists := have[g.ID]
		if exists && cur == (named{names[g.ID], g.Description, a.owner, fmt.Sprintf("%q", directory)}) {
			continue
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO user_groups (id, name, description, shared_by, central, directory_groups)
			VALUES ($1, $2, $3, $4, TRUE, $5) ON CONFLICT (id) DO UPDATE
			SET name = $2, description = $3, shared_by = $4, central = TRUE, directory_groups = $5, updated_at = NOW()`,
			g.ID, names[g.ID], g.Description, a.owner, pq.Array(directory)); err != nil {
			return err
		}
		a.changed("user_group", createdOr(exists), g.ID, names[g.ID])
	}
	return nil
}

// assignment is a role that a user group has, for a node group or, without
// one, everywhere.
type assignment struct{ group, role, nodeGroup string }

func (a *sharedApply) assignments(ctx context.Context, set *ext.SharedSet, roles map[string]string) error {
	nodeGroups := map[string]bool{}
	if err := each(ctx, a.tx, func(rows *sql.Rows) error {
		var id string
		err := rows.Scan(&id)
		for i := range set.Groups {
			nodeGroups[id] = nodeGroups[id] || set.Groups[i].ID == id
		}
		return err
	}, `SELECT id FROM node_groups WHERE managed_by = $1`, a.owner); err != nil {
		return err
	}
	have := map[assignment]string{}
	var gone []string
	if err := each(ctx, a.tx, func(rows *sql.Rows) error {
		var id string
		var k assignment
		if err := rows.Scan(&id, &k.group, &k.role, &k.nodeGroup); err != nil {
			return err
		}
		if _, twice := have[k]; twice {
			gone = append(gone, id)
			return nil
		}
		have[k] = id
		return nil
	}, `SELECT id, group_id, role_id, COALESCE(scope_id::text, '') FROM user_group_role_bindings WHERE managed_by = $1`, a.owner); err != nil {
		return err
	}
	for i := range set.UserGroups {
		g := &set.UserGroups[i]
		for _, s := range g.Assignments {
			role, ok := roles[s.RoleID]
			if !ok {
				continue // a problem already
			}
			if s.NodeGroupID != "" && !nodeGroups[s.NodeGroupID] {
				a.result.Problems = append(a.result.Problems, ext.SharedProblem{Kind: ext.SharedKindUserGroup, ID: g.ID, Name: g.Name,
					Message: fmt.Sprintf("a role for the node group %q is left out, because the node group is not shared with this server or not applied", s.NodeGroupName)})
				continue
			}
			k := assignment{g.ID, role, s.NodeGroupID}
			if _, exists := have[k]; exists {
				delete(have, k)
				continue
			}
			scope := models.ScopeGlobal
			if k.nodeGroup != "" {
				scope = models.ScopeNodeGroup
			}
			var id string
			// What was local, or is after leaving and joining again, becomes
			// the shared one.
			if err := a.tx.QueryRowContext(ctx, `WITH old AS (DELETE FROM user_group_role_bindings
					WHERE group_id = $1 AND role_id = $2 AND scope_type = $3 AND scope_id IS NOT DISTINCT FROM NULLIF($4, '')::uuid)
				INSERT INTO user_group_role_bindings (group_id, role_id, scope_type, scope_id, managed_by)
				VALUES ($1, $2, $3, NULLIF($4, '')::uuid, $5) RETURNING id`,
				k.group, k.role, scope, k.nodeGroup, a.owner).Scan(&id); err != nil {
				return err
			}
			a.changed("role_assignment", "created", id, g.Name)
		}
	}
	for _, id := range have {
		gone = append(gone, id)
	}
	for _, id := range gone {
		if _, err := a.tx.ExecContext(ctx, `DELETE FROM user_group_role_bindings WHERE id = $1`, id); err != nil {
			return err
		}
		a.changed("role_assignment", "deleted", id, "")
	}
	return nil
}

// withdrawAccess takes away the user groups and roles that are not shared
// any more. Those that something local uses stay, without what the central
// server assigned.
func (a *sharedApply) withdrawAccess(ctx context.Context, set *ext.SharedSet) error {
	groups, roles := []string{}, []string{}
	for i := range set.UserGroups {
		groups = append(groups, set.UserGroups[i].ID)
	}
	for i := range set.Roles {
		roles = append(roles, set.Roles[i].ID)
	}
	for _, o := range []struct {
		kind, remove, release string
		keep                  []string
	}{
		{"user_group",
			`DELETE FROM user_groups g WHERE shared_by = $1 AND NOT id = ANY($2::uuid[])
				AND NOT EXISTS (SELECT 1 FROM user_group_role_bindings WHERE group_id = g.id) RETURNING id, name`,
			`UPDATE user_groups SET shared_by = '', directory_groups = '{}' WHERE shared_by = $1 AND NOT id = ANY($2::uuid[]) RETURNING id, name`, groups},
		{"role",
			`DELETE FROM roles r WHERE managed_by = $1 AND NOT id = ANY($2::uuid[])
				AND NOT EXISTS (SELECT 1 FROM user_group_role_bindings WHERE role_id = r.id)
				AND NOT EXISTS (SELECT 1 FROM user_role_bindings WHERE role_id = r.id) RETURNING id, name`,
			`UPDATE roles SET managed_by = '' WHERE managed_by = $1 AND NOT id = ANY($2::uuid[]) RETURNING id, name`, roles},
	} {
		for _, step := range []struct{ query, action string }{{o.remove, "deleted"}, {o.release, "released"}} {
			if err := each(ctx, a.tx, func(rows *sql.Rows) error {
				var id, name string
				err := rows.Scan(&id, &name)
				a.changed(o.kind, step.action, id, name)
				return err
			}, step.query, a.owner, pq.Array(o.keep)); err != nil {
				return err
			}
		}
	}
	return nil
}

// blocked disables the accounts of the identities, and enables the ones
// that were disabled for that and are not in the list any more.
func (a *sharedApply) blocked(ctx context.Context, hashes []string) error {
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM blocked_identities WHERE managed_by = $1 AND NOT identity_hash = ANY($2)`,
		a.owner, pq.Array(append([]string{}, hashes...))); err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO blocked_identities (managed_by, identity_hash)
		SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING`, a.owner, pq.Array(hashes)); err != nil {
		return err
	}
	const isBlocked = `EXISTS (SELECT 1 FROM user_external_identities i JOIN blocked_identities b
		ON b.identity_hash = ` + identityHash + ` WHERE i.user_id = u.id)`
	if err := each(ctx, a.tx, func(rows *sql.Rows) error {
		var id, name string
		err := rows.Scan(&id, &name)
		a.changed("user", "enabled", id, name)
		return err
	}, `UPDATE users u SET enabled = TRUE, disabled_by = '', updated_at = NOW()
		WHERE disabled_by = $1 AND NOT `+isBlocked+` RETURNING id, username`, a.owner); err != nil {
		return err
	}
	type account struct{ id, name string }
	var accounts []account
	if err := each(ctx, a.tx, func(rows *sql.Rows) error {
		var u account
		err := rows.Scan(&u.id, &u.name)
		accounts = append(accounts, u)
		return err
	}, `SELECT u.id, u.username FROM users u WHERE u.enabled AND `+isBlocked+` ORDER BY u.id FOR UPDATE OF u`); err != nil {
		return err
	}
	for _, u := range accounts {
		// One after the other, so that the last Super Admin is left.
		res, err := a.tx.ExecContext(ctx, `WITH admins AS (SELECT DISTINCT b.user_id FROM user_role_bindings b
				JOIN roles r ON r.id = b.role_id JOIN users x ON x.id = b.user_id
				WHERE r.name = $3 AND b.scope_type = 'global' AND x.enabled)
			UPDATE users SET enabled = FALSE, disabled_by = $2, tokens_valid_after = $4, updated_at = NOW()
			WHERE id = $1 AND NOT (id IN (SELECT user_id FROM admins) AND (SELECT COUNT(*) FROM admins) = 1)`,
			u.id, a.owner, models.RoleSuperAdmin, time.Now()) // the clock of the server, as in InvalidateTokens
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			a.result.Problems = append(a.result.Problems, ext.SharedProblem{Kind: ext.SharedKindUser, ID: u.id, Name: u.name,
				Message: "the account is disabled at the central server, but it is the last Super Admin here"})
			continue
		}
		a.changed("user", "disabled", u.id, u.name)
	}
	return nil
}

// releaseAccess makes user groups, roles and accounts local.
func releaseAccess(ctx context.Context, tx *sql.Tx, owner string) (int, error) {
	total := 0
	for _, query := range []string{
		`UPDATE roles SET managed_by = '' WHERE managed_by = $1`,
		`UPDATE user_groups SET shared_by = '' WHERE shared_by = $1`,
		`UPDATE user_group_role_bindings SET managed_by = '' WHERE managed_by = $1`,
		`UPDATE users SET disabled_by = '' WHERE disabled_by = $1`,
		`DELETE FROM blocked_identities WHERE managed_by = $1`,
	} {
		res, err := tx.ExecContext(ctx, query, owner)
		if err != nil {
			return 0, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		total += int(n)
	}
	return total, nil
}
