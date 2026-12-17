// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/lib/pq"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/pkg/ext"
)

// SharedChange is something that applying a set changed.
type SharedChange struct {
	// Kind is "policy", "node_group", "policy_binding", "user_group",
	// "role", "role_assignment" or "user".
	Kind string
	// Action is "created", "updated", "deleted" or "released" (it stays as
	// a local object, because something local uses it), and for a user
	// "disabled" or "enabled".
	Action string
	ID     string
	Name   string
}

// SharedResult is the outcome of applying a set.
type SharedResult struct {
	Problems []ext.SharedProblem
	Changes  []SharedChange
	// Groups are the node groups whose nodes have to fetch their policies
	// again.
	Groups []string
}

// SharedObjectRepository applies what another server shares with this one.
type SharedObjectRepository struct {
	db *DB
}

// NewSharedObjectRepository creates a SharedObjectRepository.
func NewSharedObjectRepository(db *DB) *SharedObjectRepository {
	return &SharedObjectRepository{db: db}
}

// Export returns the node groups with the policies their nodes get: the
// released ones with an enabled binding, and the user groups with their
// roles. Unknown groups are left out.
func (r *SharedObjectRepository) Export(ctx context.Context, groupIDs, userGroupIDs []string) (*ext.SharedSet, error) {
	set := &ext.SharedSet{}
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("failed to export shared objects: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	index := map[string]int{}
	err = each(ctx, tx, func(rows *sql.Rows) error {
		var g ext.SharedNodeGroup
		if scanErr := rows.Scan(&g.ID, &g.Name, &g.Description); scanErr != nil {
			return scanErr
		}
		index[g.ID] = len(set.Groups)
		set.Groups = append(set.Groups, g)
		return nil
	}, `SELECT id, name, description FROM node_groups WHERE id = ANY($1::uuid[]) ORDER BY id`, pq.Array(groupIDs))
	if err != nil {
		return nil, fmt.Errorf("failed to export node groups: %w", err)
	}
	const shared = `FROM policy_bindings b JOIN policies p ON p.id = b.policy_id
		WHERE b.group_id = ANY($1::uuid[]) AND b.state = 'enabled' AND p.status = 'released'`
	err = each(ctx, tx, func(rows *sql.Rows) error {
		var groupID string
		var b ext.SharedBinding
		if scanErr := rows.Scan(&groupID, &b.PolicyID, &b.Priority); scanErr != nil {
			return scanErr
		}
		g := &set.Groups[index[groupID]]
		g.Bindings = append(g.Bindings, b)
		return nil
	}, `SELECT b.group_id, b.policy_id, b.priority `+shared+` ORDER BY b.group_id, b.policy_id`, pq.Array(groupIDs))
	if err != nil {
		return nil, fmt.Errorf("failed to export policy bindings: %w", err)
	}
	err = each(ctx, tx, func(rows *sql.Rows) error {
		var p ext.SharedPolicy
		if scanErr := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Type, &p.Content, &p.Version); scanErr != nil {
			return scanErr
		}
		set.Policies = append(set.Policies, p)
		return nil
	}, `SELECT id, name, COALESCE(description, ''), type, content, version FROM policies
		WHERE id IN (SELECT b.policy_id `+shared+`) ORDER BY id`, pq.Array(groupIDs))
	if err != nil {
		return nil, fmt.Errorf("failed to export policies: %w", err)
	}
	if err := exportAccess(ctx, tx, set, userGroupIDs); err != nil {
		return nil, err
	}
	return set, nil
}

func each(ctx context.Context, tx *sql.Tx, scan func(rows *sql.Rows) error, query string, args ...any) error {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Apply makes the objects managed by owner the ones of set, in one
// transaction. check says why a policy cannot be applied here; a version
// applied earlier then stays in force. Nothing is written when nothing
// changed.
func (r *SharedObjectRepository) Apply(ctx context.Context, owner string, set *ext.SharedSet, check func(p *ext.SharedPolicy) error) (*SharedResult, error) {
	a := &sharedApply{owner: owner, result: &SharedResult{}, touched: map[string]bool{}}
	err := r.locked(ctx, func(tx *sql.Tx) error {
		a.tx = tx
		if err := a.policies(ctx, set.Policies, check); err != nil {
			return err
		}
		if err := a.groups(ctx, set.Groups); err != nil {
			return err
		}
		if err := a.bindings(ctx, set.Groups); err != nil {
			return err
		}
		// Before node groups are withdrawn: a role for one counts as a use.
		if err := a.access(ctx, set); err != nil {
			return err
		}
		return a.withdraw(ctx, set)
	})
	if err != nil {
		return nil, fmt.Errorf("failed to apply shared objects: %w", err)
	}
	for id := range a.touched {
		a.result.Groups = append(a.result.Groups, id)
	}
	slices.Sort(a.result.Groups)
	return a.result, nil
}

// Release makes everything managed by owner local. It returns how many
// objects that were. What applies to the nodes stays the same.
func (r *SharedObjectRepository) Release(ctx context.Context, owner string) (int, error) {
	total := 0
	err := r.locked(ctx, func(tx *sql.Tx) error {
		for _, table := range []string{"policies", "node_groups", "policy_bindings"} {
			res, err := tx.ExecContext(ctx, `UPDATE `+table+` SET managed_by = '' WHERE managed_by = $1`, owner) //nolint:gosec // G202: constant table names
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			total += int(n)
		}
		n, err := releaseAccess(ctx, tx, owner)
		total += n
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("failed to release shared objects: %w", err)
	}
	return total, nil
}

// Adopt gives the local node group localID, which has the name of a shared
// group, the id of that group. Its nodes and whatever else refers to it
// stay. The next Apply does the rest.
func (r *SharedObjectRepository) Adopt(ctx context.Context, owner, localID string, shared *ext.SharedNodeGroup) error {
	err := r.locked(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE node_groups SET id = $1, managed_by = $2, updated_at = NOW()
			WHERE id = $3 AND name = $4 AND managed_by = '' AND NOT EXISTS (SELECT 1 FROM node_groups WHERE id = $1)`,
			shared.ID, owner, localID, shared.Name)
		if err != nil {
			return err
		}
		if n, rowsErr := res.RowsAffected(); rowsErr != nil {
			return rowsErr
		} else if n == 0 {
			return ext.ErrNotAdoptable
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("failed to adopt node group: %w", err)
	}
	return nil
}

func (r *SharedObjectRepository) locked(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('bor:shared-objects', 0))`); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// sharedApply is one run of Apply.
type sharedApply struct {
	tx     *sql.Tx
	owner  string
	result *SharedResult
	// touched are the groups whose nodes get something else now.
	touched map[string]bool
}

func (a *sharedApply) changed(kind, action, id, name string) {
	a.result.Changes = append(a.result.Changes, SharedChange{Kind: kind, Action: action, ID: id, Name: name})
}

// touchGroupsOf marks the groups a policy is bound to.
func (a *sharedApply) touchGroupsOf(ctx context.Context, policyID string) error {
	return each(ctx, a.tx, func(rows *sql.Rows) error {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		a.touched[id] = true
		return nil
	}, `SELECT group_id FROM policy_bindings WHERE policy_id = $1 AND state = 'enabled'`, policyID)
}

func (a *sharedApply) policies(ctx context.Context, policies []ext.SharedPolicy, check func(p *ext.SharedPolicy) error) error {
	for i := range policies {
		p := &policies[i]
		var have ext.SharedPolicy
		var status, managedBy string
		err := a.tx.QueryRowContext(ctx, `SELECT name, COALESCE(description, ''), type, content, version, status, managed_by
			FROM policies WHERE id = $1 FOR UPDATE`, p.ID).
			Scan(&have.Name, &have.Description, &have.Type, &have.Content, &have.Version, &status, &managedBy)
		exists := !errors.Is(err, sql.ErrNoRows)
		if err != nil && exists {
			return err
		}
		same := have.Name == p.Name && have.Description == p.Description && have.Type == p.Type &&
			have.Content == p.Content && have.Version == p.Version
		if exists && same && status == models.PolicyStateReleased && managedBy == a.owner {
			continue
		}
		if checkErr := check(p); checkErr != nil {
			msg := checkErr.Error()
			if exists && managedBy == a.owner {
				msg += "; the version this server has stays in force"
			}
			a.result.Problems = append(a.result.Problems, ext.SharedProblem{Kind: ext.SharedKindPolicy, ID: p.ID, Name: p.Name, Message: msg})
			continue
		}
		if !exists {
			if _, err = a.tx.ExecContext(ctx, `INSERT INTO policies (id, name, description, type, content, version, status, managed_by)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
				p.ID, p.Name, p.Description, p.Type, p.Content, p.Version, models.PolicyStateReleased, a.owner); err != nil {
				return err
			}
			a.changed("policy", "created", p.ID, p.Name)
			continue
		}
		if _, err = a.tx.ExecContext(ctx, `UPDATE policies SET name = $2, description = $3, type = $4, content = $5, version = $6,
			status = $7, managed_by = $8, updated_at = NOW() WHERE id = $1`,
			p.ID, p.Name, p.Description, p.Type, p.Content, p.Version, models.PolicyStateReleased, a.owner); err != nil {
			return err
		}
		// Left from a time when the policy was a local copy.
		if _, err = a.tx.ExecContext(ctx, `DELETE FROM policy_revisions WHERE policy_id = $1`, p.ID); err != nil {
			return err
		}
		if err := a.touchGroupsOf(ctx, p.ID); err != nil {
			return err
		}
		a.changed("policy", "updated", p.ID, p.Name)
	}
	return nil
}

func (a *sharedApply) groups(ctx context.Context, groups []ext.SharedNodeGroup) error {
	type row struct{ name, description, managedBy string }
	have := map[string]row{}
	byName := map[string]string{}
	err := each(ctx, a.tx, func(rows *sql.Rows) error {
		var id string
		var g row
		if err := rows.Scan(&id, &g.name, &g.description, &g.managedBy); err != nil {
			return err
		}
		have[id], byName[g.name] = g, id
		return nil
	}, `SELECT id, name, description, managed_by FROM node_groups`)
	if err != nil {
		return err
	}
	shared := map[string]bool{}
	for i := range groups {
		shared[groups[i].ID] = true
	}
	// First what every group is to be called here, and which groups give
	// their name up for that. Names are unique, and shared groups may swap
	// theirs.
	names := map[string]string{}
	rename := map[string]bool{}
	for i := range groups {
		g := &groups[i]
		cur, exists := have[g.ID]
		name := g.Name
		if other, taken := byName[g.Name]; taken && !shared[other] {
			if have[other].managedBy == a.owner {
				rename[other] = true // withdrawn
			} else {
				p := ext.SharedProblem{Kind: ext.SharedKindNodeGroup, ID: g.ID, Name: g.Name,
					Message: fmt.Sprintf("there is another node group with the name %q already", g.Name)}
				if !exists {
					p.LocalID = other
					p.Message += "; rename it, or use it as the shared one"
					a.result.Problems = append(a.result.Problems, p)
					continue
				}
				name = uniqueName(g.Name, g.ID)
				p.Message += fmt.Sprintf(", so the shared one is called %q here", name)
				a.result.Problems = append(a.result.Problems, p)
			}
		}
		names[g.ID] = name
		if exists && cur.name != name {
			rename[g.ID] = true
		}
	}
	for id := range rename {
		if _, err := a.tx.ExecContext(ctx, `UPDATE node_groups SET name = $2 WHERE id = $1`, id, uniqueName(have[id].name, id)); err != nil {
			return err
		}
	}
	for i := range groups {
		g := &groups[i]
		name, applied := names[g.ID]
		if !applied {
			continue
		}
		want := row{name, g.Description, a.owner}
		cur, exists := have[g.ID]
		switch {
		case !exists:
			if _, err := a.tx.ExecContext(ctx, `INSERT INTO node_groups (id, name, description, managed_by) VALUES ($1, $2, $3, $4)`,
				g.ID, want.name, want.description, want.managedBy); err != nil {
				return err
			}
			a.changed("node_group", "created", g.ID, name)
		case cur != want:
			if _, err := a.tx.ExecContext(ctx, `UPDATE node_groups SET name = $2, description = $3, managed_by = $4, updated_at = NOW() WHERE id = $1`,
				g.ID, want.name, want.description, want.managedBy); err != nil {
				return err
			}
			a.changed("node_group", "updated", g.ID, name)
		}
	}
	return nil
}

// uniqueName is a name for a node group that cannot have the one it should.
func uniqueName(name, id string) string {
	if r := []rune(name); len(r) > 200 {
		name = string(r[:200])
	}
	return fmt.Sprintf("%s (%.8s)", name, id)
}

type bindingPair struct{ policy, group string }

// bindings sets the bindings of the groups and policies there are.
func (a *sharedApply) bindings(ctx context.Context, groups []ext.SharedNodeGroup) error {
	type row struct {
		id, state, managedBy string
		priority             int
		central              bool
	}
	have := map[bindingPair]row{}
	err := each(ctx, a.tx, func(rows *sql.Rows) error {
		var k bindingPair
		var b row
		if err := rows.Scan(&b.id, &k.policy, &k.group, &b.state, &b.managedBy, &b.priority, &b.central); err != nil {
			return err
		}
		have[k] = b
		return nil
	}, `SELECT id, policy_id, group_id, state, managed_by, priority, central FROM policy_bindings`)
	if err != nil {
		return err
	}
	ids := map[string]bool{}
	for _, table := range []string{"policies", "node_groups"} {
		if err := each(ctx, a.tx, func(rows *sql.Rows) error {
			var id string
			err := rows.Scan(&id)
			ids[id] = true
			return err
		}, `SELECT id FROM `+table+` WHERE managed_by = $1`, a.owner); err != nil {
			return err
		}
	}
	wanted := map[bindingPair]bool{}
	for i := range groups {
		g := &groups[i]
		for _, b := range g.Bindings {
			k := bindingPair{b.PolicyID, g.ID}
			wanted[k] = true
			if !ids[b.PolicyID] || !ids[g.ID] {
				continue // not applied, which is a problem already
			}
			cur, exists := have[k]
			want := row{id: cur.id, state: models.BindingStateEnabled, managedBy: a.owner, priority: b.Priority, central: true}
			if exists && cur == want {
				continue
			}
			if _, err := a.tx.ExecContext(ctx, `INSERT INTO policy_bindings (policy_id, group_id, state, priority, managed_by, central)
				VALUES ($1, $2, $3, $4, $5, TRUE) ON CONFLICT (policy_id, group_id) DO UPDATE
				SET state = EXCLUDED.state, priority = EXCLUDED.priority, managed_by = EXCLUDED.managed_by, central = TRUE, updated_at = NOW()`,
				k.policy, k.group, want.state, want.priority, want.managedBy); err != nil {
				return err
			}
			a.touched[g.ID] = true
		}
	}
	for k, b := range have {
		if b.managedBy != a.owner || wanted[k] {
			continue
		}
		if _, err := a.tx.ExecContext(ctx, `DELETE FROM policy_bindings WHERE id = $1`, b.id); err != nil {
			return err
		}
		a.touched[k.group] = true
		a.changed("policy_binding", "deleted", b.id, "")
	}
	return nil
}

// groupInUse says whether something local refers to the node group g.
const groupInUse = `EXISTS (SELECT 1 FROM node_group_members x WHERE x.node_group_id = g.id)
	OR EXISTS (SELECT 1 FROM policy_bindings x WHERE x.group_id = g.id)
	OR EXISTS (SELECT 1 FROM secret_scopes x WHERE x.node_group_id = g.id)
	OR EXISTS (SELECT 1 FROM remote_shell_group_consent x WHERE x.node_group_id = g.id)
	OR EXISTS (SELECT 1 FROM user_role_bindings x WHERE x.scope_id = g.id)
	OR EXISTS (SELECT 1 FROM user_group_role_bindings x WHERE x.scope_id = g.id)`

// withdraw takes away the policies and groups that are not in the set. What
// something local uses stays as a local object: nodes do not lose their
// group, nor local policies their binding.
func (a *sharedApply) withdraw(ctx context.Context, set *ext.SharedSet) error {
	policyIDs := make([]string, 0, len(set.Policies))
	for i := range set.Policies {
		policyIDs = append(policyIDs, set.Policies[i].ID)
	}
	groupIDs := make([]string, 0, len(set.Groups))
	for i := range set.Groups {
		groupIDs = append(groupIDs, set.Groups[i].ID)
	}
	for _, o := range []struct {
		kind, table, inUse string
		keep               []string
	}{
		{"policy", "policies", `EXISTS (SELECT 1 FROM policy_bindings x WHERE x.policy_id = g.id)`, policyIDs},
		{"node_group", "node_groups", groupInUse, groupIDs},
	} {
		type row struct {
			id, name string
			used     bool
		}
		var gone []row
		err := each(ctx, a.tx, func(rows *sql.Rows) error {
			var g row
			if err := rows.Scan(&g.id, &g.name, &g.used); err != nil {
				return err
			}
			gone = append(gone, g)
			return nil
		}, `SELECT g.id, g.name, `+o.inUse+` FROM `+o.table+` g WHERE g.managed_by = $1 AND NOT g.id = ANY($2::uuid[])`,
			a.owner, pq.Array(o.keep))
		if err != nil {
			return err
		}
		for _, g := range gone {
			query, action := `DELETE FROM `+o.table+` WHERE id = $1`, "deleted" //nolint:gosec // G202: constant table names
			switch {
			case g.used:
				query, action = `UPDATE `+o.table+` SET managed_by = '' WHERE id = $1`, "released"
			case o.kind == "policy":
				if _, err := a.tx.ExecContext(ctx, `UPDATE policies SET replacement_policy_id = NULL WHERE replacement_policy_id = $1`, g.id); err != nil {
					return err
				}
			}
			if _, err := a.tx.ExecContext(ctx, query, g.id); err != nil {
				return err
			}
			a.changed(o.kind, action, g.id, g.name)
		}
	}
	return nil
}

// MissingSecrets returns, of the given secret ids, those that this server
// has no secret for.
func (r *SharedObjectRepository) MissingSecrets(ctx context.Context, ids []string) (map[string]bool, error) {
	missing := map[string]bool{}
	for _, id := range ids {
		missing[strings.ToLower(id)] = true
	}
	rows, err := r.db.QueryContext(ctx, `SELECT id::text FROM secrets WHERE id = ANY($1::uuid[])`, pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("failed to look up secrets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to look up secrets: %w", err)
		}
		delete(missing, id)
	}
	return missing, rows.Err()
}
