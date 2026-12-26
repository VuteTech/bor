// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestEntryID(t *testing.T) {
	for name, c := range map[string]struct {
		attrs map[string][]string
		want  string
	}{
		"Active Directory": {map[string][]string{"objectGUID": {"\x01\xff\x10"}, "cn": {"Ana"}}, "objectguid:01ff10"},
		"OpenLDAP":         {map[string][]string{"entryUUID": {"597AE2F6-16A6-1027-98F4-D28B5365DC14"}}, "entryuuid:597ae2f6-16a6-1027-98f4-d28b5365dc14"},
		"other case":       {map[string][]string{"ipauniqueid": {"a-b"}}, "ipauniqueid:a-b"},
		"unknown":          {map[string][]string{"uid": {"ana"}}, ""},
	} {
		if got := entryID(ldap.NewEntry("uid=ana,dc=example", c.attrs)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
