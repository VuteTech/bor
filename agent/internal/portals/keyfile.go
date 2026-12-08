// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package portals holds the node facilities of the desktop portals policy
// type: an editor for the key files Flatpak and xdg-desktop-portal read,
// the client of the per-user portal permission store, and the record of
// what Bor changed so it can be put back.
package portals

import (
	"bytes"
	"strings"
)

// KeyFile is a desktop-style key file ("[Group]" headers, "key=value"
// lines) edited in place: lines Bor does not touch, comments included,
// are kept as they are.
type KeyFile struct {
	lines []string
}

// ParseKeyFile reads a key file. Empty input gives an empty file.
func ParseKeyFile(data []byte) *KeyFile {
	k := &KeyFile{}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.TrimRight(text, "\n")
	if text != "" {
		k.lines = strings.Split(text, "\n")
	}
	return k
}

func groupHeader(line string) (string, bool) {
	t := strings.TrimSpace(line)
	if len(t) >= 2 && t[0] == '[' && t[len(t)-1] == ']' {
		return t[1 : len(t)-1], true
	}
	return "", false
}

func keyOf(line string) (key, value string, ok bool) {
	t := strings.TrimSpace(line)
	if t == "" || t[0] == '#' || t[0] == '[' {
		return "", "", false
	}
	i := strings.IndexByte(t, '=')
	if i <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(t[:i]), strings.TrimSpace(t[i+1:]), true
}

// groupRange returns the line range [start, end) of a group's body, and
// whether the group exists.
func (k *KeyFile) groupRange(group string) (start, end int, ok bool) {
	for i, l := range k.lines {
		if g, isHeader := groupHeader(l); isHeader {
			if ok {
				return start, i, true
			}
			if g == group {
				start, ok = i+1, true
			}
		}
	}
	return start, len(k.lines), ok
}

func (k *KeyFile) find(group, key string) int {
	start, end, ok := k.groupRange(group)
	if !ok {
		return -1
	}
	for i := start; i < end; i++ {
		if name, _, isKey := keyOf(k.lines[i]); isKey && name == key {
			return i
		}
	}
	return -1
}

// Get returns the value of a key.
func (k *KeyFile) Get(group, key string) (string, bool) {
	i := k.find(group, key)
	if i < 0 {
		return "", false
	}
	_, v, _ := keyOf(k.lines[i])
	return v, true
}

// Set writes a key, adding the group when it does not exist.
func (k *KeyFile) Set(group, key, value string) {
	line := key + "=" + value
	if i := k.find(group, key); i >= 0 {
		k.lines[i] = line
		return
	}
	start, end, ok := k.groupRange(group)
	if !ok {
		if len(k.lines) > 0 && strings.TrimSpace(k.lines[len(k.lines)-1]) != "" {
			k.lines = append(k.lines, "")
		}
		k.lines = append(k.lines, "["+group+"]", line)
		return
	}
	// Insert after the last non-blank line of the group.
	at := end
	for at > start && strings.TrimSpace(k.lines[at-1]) == "" {
		at--
	}
	k.lines = append(k.lines[:at], append([]string{line}, k.lines[at:]...)...)
}

// Remove deletes a key; a group left without keys is deleted too.
func (k *KeyFile) Remove(group, key string) {
	i := k.find(group, key)
	if i < 0 {
		return
	}
	k.lines = append(k.lines[:i], k.lines[i+1:]...)
	start, end, ok := k.groupRange(group)
	if !ok {
		return
	}
	for j := start; j < end; j++ {
		if strings.TrimSpace(k.lines[j]) != "" {
			return
		}
	}
	k.lines = append(k.lines[:start-1], k.lines[end:]...)
}

// List returns a ";"-separated list value without empty entries.
func (k *KeyFile) List(group, key string) []string {
	v, ok := k.Get(group, key)
	if !ok {
		return nil
	}
	var out []string
	for _, e := range strings.Split(v, ";") {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

// SetList writes a list value; an empty list removes the key.
func (k *KeyFile) SetList(group, key string, entries []string) {
	if len(entries) == 0 {
		k.Remove(group, key)
		return
	}
	k.Set(group, key, strings.Join(entries, ";")+";")
}

// HasKeys reports whether the file holds any key at all.
func (k *KeyFile) HasKeys() bool {
	for _, l := range k.lines {
		if _, _, ok := keyOf(l); ok {
			return true
		}
	}
	return false
}

// Bytes renders the file.
func (k *KeyFile) Bytes() []byte {
	if len(k.lines) == 0 {
		return nil
	}
	var b bytes.Buffer
	for _, l := range k.lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.Bytes()
}
