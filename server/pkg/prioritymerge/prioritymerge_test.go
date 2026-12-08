// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package prioritymerge

import (
	"reflect"
	"testing"
)

func TestResolver(t *testing.T) {
	a := Source{ID: "a", Name: "A", Priority: 10}
	b := Source{ID: "b", Name: "B", Priority: 10}
	c := Source{ID: "c", Name: "C", Priority: 5}
	d := Source{ID: "d", Name: "D", Priority: 20}
	type set struct {
		src   Source
		value string
	}
	tests := []struct {
		name         string
		sets         []set
		wantValue    string
		wantBy       string
		wantConflict []string
	}{
		{name: "single source", sets: []set{{a, "x"}}, wantValue: "x", wantBy: "a"},
		{name: "higher priority wins", sets: []set{{c, "low"}, {a, "high"}}, wantValue: "high", wantBy: "a"},
		{name: "higher priority wins in any order", sets: []set{{a, "high"}, {c, "low"}}, wantValue: "high", wantBy: "a"},
		{name: "tie with the same value", sets: []set{{b, "x"}, {a, "x"}}, wantValue: "x", wantBy: "a"},
		{name: "tie with different values", sets: []set{{a, "x"}, {b, "y"}}, wantConflict: []string{"a", "b"}},
		{name: "tie reported in name order", sets: []set{{b, "y"}, {a, "x"}}, wantConflict: []string{"a", "b"}},
		{name: "top two tie, third lower", sets: []set{{c, "x"}, {a, "x"}, {b, "y"}}, wantConflict: []string{"a", "b"}},
		{name: "tie below the winner is no conflict", sets: []set{{a, "x"}, {b, "y"}, {d, "z"}}, wantValue: "z", wantBy: "d"},
		{name: "three way tie", sets: []set{{a, "x"}, {b, "x"}, {Source{ID: "e", Name: "E", Priority: 10}, "y"}}, wantConflict: []string{"a", "b", "e"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := New("test:item", func(x, y string) bool { return x == y })
			for _, s := range tt.sets {
				r.Set("key", s.src, s.value)
			}
			values, conflicts := r.Resolve()
			if tt.wantConflict != nil {
				if len(values) != 0 || len(conflicts) != 1 {
					t.Fatalf("got values %v conflicts %v, want one conflict", values, conflicts)
				}
				var ids []string
				for _, p := range conflicts[0].Policies {
					ids = append(ids, p.ID)
				}
				if !reflect.DeepEqual(ids, tt.wantConflict) {
					t.Errorf("conflict policies = %v, want %v", ids, tt.wantConflict)
				}
				if conflicts[0].Schema != "test:item" || conflicts[0].Key != "key" || conflicts[0].Priority != 10 {
					t.Errorf("conflict = %+v", conflicts[0])
				}
				if _, _, ok := r.Lookup("key"); ok {
					t.Error("Lookup returned a value for a key in conflict")
				}
				return
			}
			if len(conflicts) != 0 || len(values) != 1 {
				t.Fatalf("got values %v conflicts %v, want one value", values, conflicts)
			}
			if values[0].Value != tt.wantValue || values[0].By.ID != tt.wantBy {
				t.Errorf("got %q by %q, want %q by %q", values[0].Value, values[0].By.ID, tt.wantValue, tt.wantBy)
			}
			if v, by, ok := r.Lookup("key"); !ok || v != tt.wantValue || by.ID != tt.wantBy {
				t.Errorf("Lookup = %q, %q, %v", v, by.ID, ok)
			}
		})
	}
}

func TestResolverKeyOrderAndLookupMiss(t *testing.T) {
	r := New("s", func(x, y int) bool { return x == y })
	src := Source{ID: "a", Name: "A"}
	r.Set("second", src, 2)
	r.Set("first", src, 1)
	values, _ := r.Resolve()
	if len(values) != 2 || values[0].Key != "second" || values[1].Key != "first" {
		t.Errorf("values = %v, want first-set order", values)
	}
	if _, _, ok := r.Lookup("missing"); ok {
		t.Error("Lookup found a key nobody set")
	}
}

func TestMessage(t *testing.T) {
	tests := []struct {
		names []string
		want  string
	}{
		{[]string{"A", "B"}, `conflicting values from policies "A" and "B" at the same priority 7; raise one binding's priority`},
		{[]string{"A", "B", "C"}, `conflicting values from policies "A", "B" and "C" at the same priority 7; raise one binding's priority`},
	}
	for _, tt := range tests {
		if got := Message(7, tt.names...); got != tt.want {
			t.Errorf("Message(%v) = %q, want %q", tt.names, got, tt.want)
		}
	}
}

func TestInvolvedIn(t *testing.T) {
	conflicts := []Conflict{
		{Key: "k1", Policies: []Source{{ID: "a"}, {ID: "b"}}},
		{Key: "k2", Policies: []Source{{ID: "b"}, {ID: "c"}}},
	}
	if got := InvolvedIn(conflicts, "a"); len(got) != 1 || got[0].Key != "k1" {
		t.Errorf("InvolvedIn(a) = %v", got)
	}
	if got := InvolvedIn(conflicts, "b"); len(got) != 2 {
		t.Errorf("InvolvedIn(b) = %v", got)
	}
	if got := InvolvedIn(conflicts, "z"); got != nil {
		t.Errorf("InvolvedIn(z) = %v", got)
	}
}
