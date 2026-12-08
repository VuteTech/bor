// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package portals

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"
)

// TokenDeny is a denial ("!token") in a list-valued key, the way Flatpak
// overrides take a permission away.
type TokenDeny struct {
	Group, Key, Token string
}

// KeySet is a key that must hold a value.
type KeySet struct {
	Group, Key, Value string
}

// FileDesired is what Bor wants to hold in one key file. Everything else
// in the file belongs to somebody else and is left alone.
type FileDesired struct {
	Tokens []TokenDeny
	Keys   []KeySet
}

// Empty reports whether nothing is wanted.
func (d FileDesired) Empty() bool { return len(d.Tokens) == 0 && len(d.Keys) == 0 }

func tokenKey(t TokenDeny) string { return t.Group + Sep + t.Key + Sep + t.Token }
func keyKey(k KeySet) string      { return k.Group + Sep + k.Key }

// grants reports whether a list entry gives token, with or without an
// access suffix such as ":ro".
func grants(entry, token string) bool {
	return entry == token || strings.HasPrefix(entry, token+":")
}

func contains(list []string, v string) bool {
	for _, e := range list {
		if e == v {
			return true
		}
	}
	return false
}

// maxKeyFileSize bounds the key files the agent reads.
const maxKeyFileSize = 1 << 20

// ReadKeyFile reads a key file; a missing file is empty and reported as
// such.
func ReadKeyFile(path string) (kf *KeyFile, exists bool, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // G304: callers pass managed system paths or validated per-user paths
	if errors.Is(err, os.ErrNotExist) {
		return ParseKeyFile(nil), false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer f.Close() //nolint:errcheck // read-only
	st, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxKeyFileSize {
		return nil, false, fmt.Errorf("%s is not a regular file of reasonable size", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFileSize))
	if err != nil {
		return nil, false, err
	}
	return ParseKeyFile(data), true, nil
}

// ApplyFile edits the key file at path so that desired holds, and puts
// back what st records but desired no longer asks for. st is updated to
// describe the file afterwards; write stores the new content. It reports
// whether the file changed.
func ApplyFile(path string, desired FileDesired, st *FileState, write func(path string, data []byte) error) (bool, error) {
	kf, exists, err := ReadKeyFile(path)
	if err != nil {
		return false, err
	}
	before := kf.Bytes()
	if !exists && st.Empty() {
		st.Created = true
	}
	if st.Keys == nil {
		st.Keys = map[string]KeyPrior{}
	}
	if st.Tokens == nil {
		st.Tokens = map[string][]string{}
	}

	wantTokens := map[string]TokenDeny{}
	for _, t := range desired.Tokens {
		wantTokens[tokenKey(t)] = t
	}
	wantKeys := map[string]KeySet{}
	for _, k := range desired.Keys {
		wantKeys[keyKey(k)] = k
	}

	// Put back what is no longer wanted.
	for id, prior := range st.Tokens {
		if _, ok := wantTokens[id]; ok {
			continue
		}
		parts := strings.SplitN(id, Sep, 3)
		if len(parts) == 3 {
			var entries []string
			for _, e := range kf.List(parts[0], parts[1]) {
				if e != "!"+parts[2] {
					entries = append(entries, e)
				}
			}
			for _, p := range prior {
				if !contains(entries, p) {
					entries = append(entries, p)
				}
			}
			kf.SetList(parts[0], parts[1], entries)
		}
		delete(st.Tokens, id)
	}
	for id, prior := range st.Keys {
		if _, ok := wantKeys[id]; ok {
			continue
		}
		parts := strings.SplitN(id, Sep, 2)
		if len(parts) == 2 {
			if prior.Had {
				kf.Set(parts[0], parts[1], prior.Prior)
			} else {
				kf.Remove(parts[0], parts[1])
			}
		}
		delete(st.Keys, id)
	}

	// Apply what is wanted, in a stable order.
	tokenIDs := make([]string, 0, len(wantTokens))
	for id := range wantTokens {
		tokenIDs = append(tokenIDs, id)
	}
	sort.Strings(tokenIDs)
	for _, id := range tokenIDs {
		t := wantTokens[id]
		entries := kf.List(t.Group, t.Key)
		deny := "!" + t.Token
		var kept, removed []string
		for _, e := range entries {
			if grants(e, t.Token) {
				removed = append(removed, e)
			} else {
				kept = append(kept, e)
			}
		}
		if contains(kept, deny) && len(removed) == 0 {
			continue // already denied; if Bor did not add it, it is not Bor's to remove
		}
		if !contains(kept, deny) {
			kept = append(kept, deny)
		}
		// When a grant came back after Bor's write, the first record stays:
		// it is what the file held before Bor touched it.
		if _, ok := st.Tokens[id]; !ok {
			if removed == nil {
				removed = []string{}
			}
			st.Tokens[id] = removed
		}
		kf.SetList(t.Group, t.Key, kept)
	}
	keyIDs := make([]string, 0, len(wantKeys))
	for id := range wantKeys {
		keyIDs = append(keyIDs, id)
	}
	sort.Strings(keyIDs)
	for _, id := range keyIDs {
		k := wantKeys[id]
		cur, had := kf.Get(k.Group, k.Key)
		if had && cur == k.Value {
			continue
		}
		if _, ok := st.Keys[id]; !ok {
			st.Keys[id] = KeyPrior{Had: had, Prior: cur}
		}
		kf.Set(k.Group, k.Key, k.Value)
	}

	after := kf.Bytes()
	if st.Empty() && st.Created && !kf.HasKeys() {
		// Bor made the file and nothing of anybody else is in it.
		if exists {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return false, err
			}
			return true, nil
		}
		return false, nil
	}
	if bytes.Equal(before, after) && exists {
		return false, nil
	}
	if !exists && len(after) == 0 {
		return false, nil
	}
	if err := write(path, after); err != nil {
		return false, err
	}
	return true, nil
}

// MissingInFile lists what desired asks for and the file does not hold,
// as short descriptions; nil means the file complies.
func MissingInFile(path string, desired FileDesired) ([]string, error) {
	kf, _, err := ReadKeyFile(path)
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, t := range desired.Tokens {
		entries := kf.List(t.Group, t.Key)
		ok := contains(entries, "!"+t.Token)
		for _, e := range entries {
			if grants(e, t.Token) {
				ok = false
			}
		}
		if !ok {
			missing = append(missing, t.Key+" "+t.Token)
		}
	}
	for _, k := range desired.Keys {
		if v, ok := kf.Get(k.Group, k.Key); !ok || v != k.Value {
			missing = append(missing, k.Key)
		}
	}
	return missing, nil
}

// Regrants lists the tokens and keys of desired that the key file at path
// gives back: a grant of a denied token or a bus name set to anything but
// "none". It is how a per-user override is checked against a system one.
func Regrants(path string, desired FileDesired) (FileDesired, error) {
	var out FileDesired
	kf, exists, err := ReadKeyFile(path)
	if err != nil || !exists {
		return out, err
	}
	for _, t := range desired.Tokens {
		for _, e := range kf.List(t.Group, t.Key) {
			if grants(e, t.Token) {
				out.Tokens = append(out.Tokens, t)
				break
			}
		}
	}
	for _, k := range desired.Keys {
		if v, ok := kf.Get(k.Group, k.Key); ok && v != k.Value {
			out.Keys = append(out.Keys, k)
		}
	}
	return out, nil
}
