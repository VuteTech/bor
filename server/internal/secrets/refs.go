// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package secrets

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// RefPrefix starts a reference to a secret. Policy content and settings
// hold "bor-secret:<id>" in place of the value.
const RefPrefix = "bor-secret:"

var (
	refRE      = regexp.MustCompile(`^bor-secret:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
	refFindRE  = regexp.MustCompile(`bor-secret:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`)
	refQuoteRE = regexp.MustCompile(`"bor-secret:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"`)
)

// Ref returns the reference to the secret with the given id.
func Ref(id string) string { return RefPrefix + id }

// IsRef reports whether v is a reference to a secret.
func IsRef(v string) bool { return refRE.MatchString(v) }

// LooksLikeRef reports whether v starts like a reference. A value that
// does but is not a well-formed reference is a mistake, not a secret.
func LooksLikeRef(v string) bool { return strings.HasPrefix(v, RefPrefix) }

// RefID returns the id of the secret v refers to.
func RefID(v string) (string, bool) {
	m := refRE.FindStringSubmatch(v)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// FindRefs returns the ids of the secrets the text refers to, each
// once, sorted.
func FindRefs(text string) []string {
	seen := map[string]bool{}
	for _, m := range refFindRE.FindAllStringSubmatch(text, -1) {
		seen[m[1]] = true
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Lookup returns the value of a secret by id.
type Lookup func(id string) (Value, error)

// ResolveMessage replaces every string field of msg that is a
// reference by the value of the secret, in place. It stops at the
// first secret that cannot be resolved.
func ResolveMessage(msg proto.Message, lookup Lookup) error {
	if msg == nil {
		return nil
	}
	return resolveReflect(msg.ProtoReflect(), lookup)
}

func resolveString(s string, lookup Lookup) (out string, changed bool, err error) {
	id, ok := RefID(s)
	if !ok {
		return s, false, nil
	}
	v, err := lookup(id)
	if err != nil {
		return "", false, err
	}
	return v.RevealString(), true, nil
}

func resolveReflect(m protoreflect.Message, lookup Lookup) error {
	var firstErr error
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsMap():
			mp := v.Map()
			valKind := fd.MapValue().Kind()
			mp.Range(func(k protoreflect.MapKey, mv protoreflect.Value) bool {
				switch valKind {
				case protoreflect.StringKind:
					if s, changed, err := resolveString(mv.String(), lookup); err != nil {
						firstErr = err
					} else if changed {
						mp.Set(k, protoreflect.ValueOfString(s))
					}
				case protoreflect.MessageKind:
					firstErr = resolveReflect(mv.Message(), lookup)
				default:
				}
				return firstErr == nil
			})
		case fd.IsList():
			list := v.List()
			for i := 0; i < list.Len() && firstErr == nil; i++ {
				switch fd.Kind() {
				case protoreflect.StringKind:
					if s, changed, err := resolveString(list.Get(i).String(), lookup); err != nil {
						firstErr = err
					} else if changed {
						list.Set(i, protoreflect.ValueOfString(s))
					}
				case protoreflect.MessageKind:
					firstErr = resolveReflect(list.Get(i).Message(), lookup)
				default:
				}
			}
		case fd.Kind() == protoreflect.StringKind:
			if s, changed, err := resolveString(v.String(), lookup); err != nil {
				firstErr = err
			} else if changed {
				m.Set(fd, protoreflect.ValueOfString(s))
			}
		case fd.Kind() == protoreflect.MessageKind:
			firstErr = resolveReflect(v.Message(), lookup)
		default:
		}
		return firstErr == nil
	})
	return firstErr
}

// ResolveJSON replaces every JSON string of text that is a reference
// by the value of the secret.
func ResolveJSON(text string, lookup Lookup) (string, error) {
	if !strings.Contains(text, RefPrefix) {
		return text, nil
	}
	var firstErr error
	out := refQuoteRE.ReplaceAllStringFunc(text, func(q string) string {
		if firstErr != nil {
			return q
		}
		v, err := lookup(refQuoteRE.FindStringSubmatch(q)[1])
		if err != nil {
			firstErr = err
			return q
		}
		enc, err := json.Marshal(v.RevealString())
		if err != nil {
			firstErr = err
			return q
		}
		return string(enc)
	})
	if firstErr != nil {
		return "", firstErr
	}
	return out, nil
}
