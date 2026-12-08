// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package secrets

import (
	"context"
	"errors"
	"fmt"
)

type accessKey struct{}

// WithAccess records for which node groups the caller of a request may
// use and create secrets.
func WithAccess(ctx context.Context, acc Access) context.Context {
	return context.WithValue(ctx, accessKey{}, acc)
}

// AccessFrom returns the access recorded in ctx. Work the server does
// on its own, such as an import at startup, has none and acts for all
// node groups.
func AccessFrom(ctx context.Context) Access {
	if acc, ok := ctx.Value(accessKey{}).(Access); ok {
		return acc
	}
	return System("system")
}

// CreateForPolicy stores a value the author of a policy entered. The
// secret belongs to all node groups when the author has a global role,
// and to the author's node groups otherwise.
func (s *Store) CreateForPolicy(ctx context.Context, name, kind string, v Value) (string, error) {
	acc := AccessFrom(ctx)
	in := &CreateInput{Name: name, Kind: kind, Value: v, Scoped: !acc.Global, GroupIDs: acc.Groups,
		Description: "Entered in a policy."}
	if len(in.Name) > maxNameLen-8 {
		in.Name = in.Name[:maxNameLen-8]
	}
	base := in.Name
	for attempt := 0; ; attempt++ {
		rec, err := s.Create(ctx, acc, in)
		if err == nil {
			return rec.ID, nil
		}
		if !errors.Is(err, ErrNameTaken) || attempt >= 5 {
			return "", err
		}
		// The same field was entered before: number the newer secret.
		suffix, ierr := newID()
		if ierr != nil {
			return "", ierr
		}
		in.Name = fmt.Sprintf("%s (%s)", base, suffix[:4])
	}
}

// CheckContentRefs verifies the secrets the content of a policy refers
// to, for the caller recorded in ctx.
func (s *Store) CheckContentRefs(ctx context.Context, content string) error {
	return s.CheckRefs(ctx, AccessFrom(ctx), content)
}
