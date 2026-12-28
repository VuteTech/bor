// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/VuteTech/Bor/server/pkg/ext"
)

const (
	sharedOwner = "test"
	groupA      = "aaaaaaaa-0000-0000-0000-000000000001"
	groupB      = "aaaaaaaa-0000-0000-0000-000000000002"
	policyA     = "bbbbbbbb-0000-0000-0000-000000000001"
	localGroup  = "cccccccc-0000-0000-0000-000000000001"
	localPolicy = "cccccccc-0000-0000-0000-000000000002"
	testNode    = "cccccccc-0000-0000-0000-000000000003"
)

// sharedDB is the PostgreSQL database that BOR_TEST_DATABASE_URL names. The
// test empties it, and is skipped without one.
type sharedDB struct {
	*testing.T
	db   *DB
	repo *SharedObjectRepository
}

func newSharedDB(t *testing.T) *sharedDB {
	t.Helper()
	url := os.Getenv("BOR_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("BOR_TEST_DATABASE_URL is not set")
	}
	conn, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	db, err := Wrap(conn)
	if err != nil {
		t.Fatal(err)
	}
	d := &sharedDB{T: t, db: db, repo: NewSharedObjectRepository(db)}
	d.exec(`DROP SCHEMA public CASCADE`)
	d.exec(`CREATE SCHEMA public`)
	if err := RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *sharedDB) exec(query string, args ...any) {
	d.Helper()
	if _, err := d.db.ExecContext(context.Background(), query, args...); err != nil {
		d.Fatalf("%s: %v", query, err)
	}
}

func (d *sharedDB) value(query string, args ...any) string {
	d.Helper()
	var v string
	if err := d.db.QueryRowContext(context.Background(), `SELECT COALESCE((`+query+`)::text, '-')`, args...).Scan(&v); err != nil {
		d.Fatalf("%s: %v", query, err)
	}
	return v
}

func (d *sharedDB) apply(set *ext.SharedSet) *SharedResult {
	d.Helper()
	res, err := d.repo.Apply(context.Background(), sharedOwner, set, func(p *ext.SharedPolicy) error {
		if strings.Contains(p.Content, "invalid") {
			return errors.New("not accepted")
		}
		return nil
	})
	if err != nil {
		d.Fatal(err)
	}
	return res
}

func sharedSet(groupName string, version int, content string) *ext.SharedSet {
	return &ext.SharedSet{
		Groups:   []ext.SharedNodeGroup{{ID: groupA, Name: groupName, Bindings: []ext.SharedBinding{{PolicyID: policyA, Priority: 7}}}},
		Policies: []ext.SharedPolicy{{ID: policyA, Name: "Central policy", Type: "Firefox", Content: content, Version: version}},
	}
}

func TestSharedObjects(t *testing.T) {
	d := newSharedDB(t)
	d.exec(`INSERT INTO node_groups (id, name) VALUES ($1, 'Local')`, localGroup)
	d.exec(`INSERT INTO policies (id, name, description, type, content, status) VALUES ($1, 'Local policy', '', 'Firefox', '{}', 'released')`, localPolicy)
	d.exec(`INSERT INTO nodes (id, name) VALUES ($1, 'pc')`, testNode)
	d.exec(`INSERT INTO policy_bindings (policy_id, group_id, state, priority) VALUES ($1, $2, 'enabled', 3)`, localPolicy, localGroup)

	res := d.apply(sharedSet("Laptops", 1, `{"a": 1}`))
	if len(res.Problems) != 0 || len(res.Changes) != 2 || !slices.Equal(res.Groups, []string{groupA}) {
		t.Fatalf("first: %+v", res)
	}
	if res = d.apply(sharedSet("Laptops", 2, `{"a": 2}`)); len(res.Changes) != 1 || !slices.Equal(res.Groups, []string{groupA}) {
		t.Fatalf("a new version: %+v", res)
	}
	if res = d.apply(sharedSet("Laptops", 2, `{"a": 2}`)); len(res.Changes)+len(res.Groups)+len(res.Problems) != 0 {
		t.Fatalf("nothing changed, but: %+v", res)
	}
	if got := d.value(`SELECT state || priority || central || managed_by FROM policy_bindings WHERE policy_id = $1`, policyA); got != "enabled7truetest" {
		t.Errorf("binding: %s", got)
	}

	d.exec(`INSERT INTO node_group_members (node_id, node_group_id) VALUES ($1, $2), ($1, $3)`, testNode, groupA, localGroup)
	policies, err := NewPolicyBindingRepository(d.db).ListPoliciesByGroupIDs(context.Background(), []string{groupA, localGroup})
	if err != nil || len(policies) != 2 {
		t.Fatalf("%v %v", policies, err)
	}
	for _, p := range policies {
		if p.Central != (p.ID == policyA) {
			t.Errorf("%s: central is %v", p.Name, p.Central)
		}
	}

	// A version that is not accepted leaves the earlier one in force.
	res = d.apply(sharedSet("Laptops", 3, `{"invalid": 1}`))
	if len(res.Problems) != 1 || len(res.Changes) != 0 || d.value(`SELECT version FROM policies WHERE id = $1`, policyA) != "2" {
		t.Errorf("invalid: %+v", res)
	}

	two := func(a, b string) *ext.SharedSet {
		set := sharedSet(a, 2, `{"a": 2}`)
		set.Groups = append(set.Groups, ext.SharedNodeGroup{ID: groupB, Name: b})
		return set
	}
	d.apply(two("Laptops", "Desktops"))
	if res = d.apply(two("Desktops", "Laptops")); len(res.Problems) != 0 || d.value(`SELECT name FROM node_groups WHERE id = $1`, groupB) != "Laptops" {
		t.Errorf("swapped names: %+v", res)
	}

	// A shared group gets the name of a local one later.
	res = d.apply(two("Local", "Laptops"))
	if len(res.Problems) != 1 || res.Problems[0].LocalID != "" || d.value(`SELECT name FROM node_groups WHERE id = $1`, groupA) != "Local (aaaaaaaa)" {
		t.Errorf("renamed to a local name: %+v", res)
	}
	if res = d.apply(two("Local", "Laptops")); len(res.Changes) != 0 {
		t.Errorf("the same again: %+v", res)
	}

	// Withdrawn: the group with a node stays as a local one, the empty one
	// goes.
	if res = d.apply(&ext.SharedSet{}); !slices.Equal(res.Groups, []string{groupA}) {
		t.Errorf("withdrawn: %+v", res)
	}
	for query, want := range map[string]string{
		`SELECT managed_by FROM node_groups WHERE id = '` + groupA + `'`: "",
		`SELECT count(*) FROM node_groups WHERE id = '` + groupB + `'`:   "0",
		`SELECT count(*) FROM policies WHERE id = '` + policyA + `'`:     "0",
		`SELECT count(*) FROM policy_bindings`:                           "1",
		`SELECT count(*) FROM node_group_members`:                        "2",
	} {
		if got := d.value(query); got != want {
			t.Errorf("%s: %q, want %q", query, got, want)
		}
	}
	if res = d.apply(sharedSet("Laptops", 2, `{"a": 2}`)); len(res.Problems) != 0 || d.value(`SELECT name || managed_by FROM node_groups WHERE id = $1`, groupA) != "Laptopstest" {
		t.Errorf("shared again: %+v", res)
	}
}

func TestAdoptAndRelease(t *testing.T) {
	d := newSharedDB(t)
	ctx := context.Background()
	d.exec(`INSERT INTO node_groups (id, name) VALUES ($1, 'Laptops')`, localGroup)
	d.exec(`INSERT INTO nodes (id, name) VALUES ($1, 'pc')`, testNode)
	d.exec(`INSERT INTO node_group_members (node_id, node_group_id) VALUES ($1, $2)`, testNode, localGroup)
	set := sharedSet("Laptops", 1, `{"a": 1}`)
	res := d.apply(set)
	if len(res.Problems) != 1 || res.Problems[0].LocalID != localGroup || len(res.Groups) != 0 {
		t.Fatalf("clash: %+v", res)
	}
	if err := d.repo.Adopt(ctx, sharedOwner, localGroup, &set.Groups[0]); err != nil {
		t.Fatal(err)
	}
	if err := d.repo.Adopt(ctx, sharedOwner, localGroup, &set.Groups[0]); !errors.Is(err, ext.ErrNotAdoptable) {
		t.Errorf("adopted twice: %v", err)
	}
	if res = d.apply(set); len(res.Problems) != 0 || !slices.Equal(res.Groups, []string{groupA}) {
		t.Errorf("after adopting: %+v", res)
	}
	if got := d.value(`SELECT node_group_id FROM node_group_members WHERE node_id = $1`, testNode); got != groupA {
		t.Errorf("the node is in %s", got)
	}
	if got := d.value(`SELECT count(*) FROM pg_constraint WHERE confrelid = 'node_groups'::regclass AND contype = 'f' AND confupdtype <> 'c'`); got != "0" {
		t.Errorf("%s foreign keys to node_groups do not follow a change of the id", got)
	}

	n, err := d.repo.Release(ctx, sharedOwner)
	if err != nil || n != 3 {
		t.Errorf("released %d, %v", n, err)
	}
	if got := d.value(`SELECT central::text || managed_by FROM policy_bindings`); got != "true" {
		t.Errorf("a released binding: %s", got)
	}
	out, err := d.repo.Export(ctx, []string{groupA, groupB}, nil)
	if err != nil || len(out.Groups) != 1 || len(out.Policies) != 1 || fmt.Sprint(out.Groups[0].Bindings) != fmt.Sprint(set.Groups[0].Bindings) {
		t.Errorf("exported %+v, %v", out, err)
	}
}
