// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/prioritymerge"
)

// DConfDBDir is the base directory for dconf database keyfiles.
const DConfDBDir = "/etc/dconf/db"

// DConfProfilePath is the profile that names the databases every session
// reads. A database that is not listed there is not enforced.
const DConfProfilePath = "/etc/dconf/profile/user"

// dconfDBDir is DConfDBDir; tests point it elsewhere.
var dconfDBDir = DConfDBDir

// ListBorDConfDatabases returns the names of the databases that hold a key
// file this agent wrote.
func ListBorDConfDatabases() []string {
	matches, _ := filepath.Glob(filepath.Join(dconfDBDir, "*.d", "00-bor"))
	var names []string
	for _, m := range matches {
		data, err := os.ReadFile(m) //nolint:gosec // G304: path from a glob under the dconf directory
		if err != nil || !strings.HasPrefix(string(data), dconfManagedHeader) {
			continue // not a file of this agent
		}
		names = append(names, strings.TrimSuffix(filepath.Base(filepath.Dir(m)), ".d"))
	}
	return names
}

// DConfFilePaths returns the key file and the locks file of a database.
func DConfFilePaths(dbName string) (keyfile, locks string) {
	dbDir := filepath.Join(dconfDBDir, dbName+".d")
	return filepath.Join(dbDir, "00-bor"), filepath.Join(dbDir, "locks", "bor")
}

// RemoveBorDConfFiles removes the files of this agent from every database
// but keep ("" keeps none) and reports whether it removed any. The caller
// compiles the databases afterwards. Without this the settings and locks
// of a policy stayed in force after the policy was removed, or after its
// database name changed.
func RemoveBorDConfFiles(keep string) (removed bool, err error) {
	for _, name := range ListBorDConfDatabases() {
		if name == keep {
			continue
		}
		keyfile, locks := DConfFilePaths(name)
		for _, p := range []string{keyfile, locks} {
			if rmErr := os.Remove(p); rmErr != nil && !os.IsNotExist(rmErr) {
				if err == nil {
					err = fmt.Errorf("dconf: remove %s: %w", p, rmErr)
				}
				continue
			}
			removed = true
		}
	}
	return removed, err
}

// DConfUpdate compiles the databases from their directories.
func DConfUpdate() error {
	if out, err := exec.Command("dconf", "update").CombinedOutput(); err != nil {
		return fmt.Errorf("dconf update failed: %w\noutput: %s", err, out)
	}
	return nil
}

// dconfManagedHeader is prepended to every dconf keyfile written by Bor.
const dconfManagedHeader = "# This file is managed by Bor. Do not edit manually.\n# Changes will be overwritten by policy enforcement.\n\n"

// DConfItemResult is the compliance result for a single DConf entry.
type DConfItemResult struct {
	SchemaID string
	Key      string
	Status   pb.ComplianceStatus
	Message  string
}

// Compliance item schema of the dconf database name. The items of the
// keys use the GSettings schema ID as their schema.
const dconfItemDatabase = "dconf:database"

// DConfPolicySource is one bound Dconf policy with its binding.
type DConfPolicySource struct {
	Source prioritymerge.Source
	Policy *pb.DConfPolicy
}

// MergeDConfPolicies merges the bound policies by binding priority. A
// (schema_id, path, key) comes from the policy with the highest priority;
// a key that policies of the same priority give different values or locks
// is left out and returned as a conflict. The database name follows the
// same rule and falls back to "local".
func MergeDConfPolicies(sources []DConfPolicySource) (*pb.DConfPolicy, []prioritymerge.Conflict) {
	sorted := make([]DConfPolicySource, 0, len(sources))
	for _, s := range sources {
		if s.Policy != nil {
			sorted = append(sorted, s)
		}
	}
	sort.SliceStable(sorted, func(i, j int) bool { return prioritymerge.Less(sorted[i].Source, sorted[j].Source) })

	type entryKey struct{ schemaID, path, key string }
	// One resolver per schema, so a conflict carries the schema ID the
	// compliance items of the key use.
	resolvers := make(map[string]*prioritymerge.Resolver[*pb.DConfEntry])
	var schemaOrder []string
	keys := make(map[string]entryKey)
	same := func(a, b *pb.DConfEntry) bool {
		return NormalizeGVariant(a.GetValue()) == NormalizeGVariant(b.GetValue()) && a.GetLock() == b.GetLock()
	}
	dbNames := prioritymerge.New(dconfItemDatabase, func(a, b string) bool { return a == b })

	for _, s := range sorted {
		if name := s.Policy.GetDbName(); name != "" {
			dbNames.Set("db_name", s.Source, name)
		}
		for _, e := range s.Policy.GetEntries() {
			r := resolvers[e.GetSchemaId()]
			if r == nil {
				r = prioritymerge.New(e.GetSchemaId(), same)
				resolvers[e.GetSchemaId()] = r
				schemaOrder = append(schemaOrder, e.GetSchemaId())
			}
			k := entryKey{e.GetSchemaId(), e.GetPath(), e.GetKey()}
			id := k.path + "\x00" + k.key
			keys[k.schemaID+"\x00"+id] = k
			r.Set(id, s.Source, e)
		}
	}

	var merged []*pb.DConfEntry
	var conflicts []prioritymerge.Conflict
	for _, schemaID := range schemaOrder {
		values, cs := resolvers[schemaID].Resolve()
		for _, v := range values {
			merged = append(merged, v.Value)
		}
		for i := range cs {
			cs[i].Key = keys[schemaID+"\x00"+cs[i].Key].key
		}
		conflicts = append(conflicts, cs...)
	}

	dbName := "local"
	if name, _, ok := dbNames.Lookup("db_name"); ok {
		dbName = name
	}
	conflicts = append(conflicts, dbNames.Conflicts()...)

	return &pb.DConfPolicy{Entries: merged, DbName: dbName}, conflicts
}

// DConfPolicyToFiles converts a DConfPolicy to the raw bytes of the keyfile
// and the locks file that should be written under /etc/dconf/db/<db>.d/.
//
// keyfile content uses dconf INI path syntax: [org/gnome/desktop/screensaver]
// locksfile content: one absolute dconf path per locked key.
func DConfPolicyToFiles(pol *pb.DConfPolicy) (keyfile, locksfile []byte) {
	// Group entries by section path.
	type section struct {
		path    string
		entries []*pb.DConfEntry
	}
	pathIndex := make(map[string]int)
	var sections []section

	for _, e := range pol.GetEntries() {
		sectionPath := schemaToPath(e.GetSchemaId(), e.GetPath())
		idx, ok := pathIndex[sectionPath]
		if !ok {
			idx = len(sections)
			sections = append(sections, section{path: sectionPath})
			pathIndex[sectionPath] = idx
		}
		sections[idx].entries = append(sections[idx].entries, e)
	}

	var kf bytes.Buffer
	var lf bytes.Buffer

	for _, sec := range sections {
		fmt.Fprintf(&kf, "[%s]\n", sec.path)
		for _, e := range sec.entries {
			fmt.Fprintf(&kf, "%s=%s\n", e.GetKey(), e.GetValue())
			if e.GetLock() {
				fmt.Fprintf(&lf, "/%s/%s\n", sec.path, e.GetKey())
			}
		}
		kf.WriteByte('\n')
	}

	return kf.Bytes(), lf.Bytes()
}

// schemaToPath converts a schema ID and optional path override to a dconf
// INI section path (dots replaced with slashes, leading/trailing slashes
// removed from the schema-derived form).
//
//	"org.gnome.desktop.screensaver"  → "org/gnome/desktop/screensaver"
//	path="/org/gnome/foo/"           → "org/gnome/foo"  (override wins)
func schemaToPath(schemaID, pathOverride string) string {
	if pathOverride != "" {
		p := strings.Trim(pathOverride, "/")
		return p
	}
	return strings.ReplaceAll(schemaID, ".", "/")
}

// SyncDConfFiles writes the keyfile and locks file under
// /etc/dconf/db/<dbName>.d/ and runs dconf update.
//
// It creates the necessary directories, backs up pre-existing unmanaged files,
// and ensures /etc/dconf/profile/user contains "system-db:<dbName>".
func SyncDConfFiles(dbName string, keyfile, locksfile []byte) error {
	if dbName == "" {
		dbName = "local"
	}
	// dbName is server-supplied and used as a path component under
	// /etc/dconf/db — reject anything that could escape the directory.
	if !isValidPathIdentifier(dbName) {
		return fmt.Errorf("dconf: invalid db name %q", dbName)
	}

	dbDir := filepath.Join(DConfDBDir, dbName+".d")
	locksDir := filepath.Join(dbDir, "locks")

	for _, dir := range []string{dbDir, locksDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: dconf directories must be world-readable for desktop sessions
			return fmt.Errorf("dconf: create dir %s: %w", dir, err)
		}
	}

	keyfilePath := filepath.Join(dbDir, "00-bor")
	locksPath := filepath.Join(locksDir, "bor")

	if err := BackupOriginal(keyfilePath); err != nil {
		return fmt.Errorf("dconf: backup keyfile: %w", err)
	}
	if err := BackupOriginal(locksPath); err != nil {
		return fmt.Errorf("dconf: backup locksfile: %w", err)
	}

	if err := WriteFileAtomically(keyfilePath, append([]byte(dconfManagedHeader), keyfile...)); err != nil {
		return fmt.Errorf("dconf: write keyfile: %w", err)
	}
	if err := WriteFileAtomically(locksPath, locksfile); err != nil {
		return fmt.Errorf("dconf: write locksfile: %w", err)
	}

	if err := ensureDConfProfile(dbName); err != nil {
		return fmt.Errorf("dconf: update profile: %w", err)
	}

	if out, err := exec.Command("dconf", "update").CombinedOutput(); err != nil {
		return fmt.Errorf("dconf update failed: %w\noutput: %s", err, out)
	}

	return nil
}

// ensureDConfProfile ensures /etc/dconf/profile/user contains the line
// "system-db:<dbName>".  Existing content is preserved.
// Uses atomic write (temp file + rename) to avoid corruption on crash.
func ensureDConfProfile(dbName string) error {
	profilePath := DConfProfilePath
	desired := "system-db:" + dbName

	data, err := os.ReadFile(profilePath) //nolint:gosec // G304: fixed system path
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read profile: %w", err)
	}

	// Scan existing lines — return early if already present.
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) == desired {
			return nil // already present
		}
	}

	// Build the new content in memory.
	var buf bytes.Buffer
	if len(data) == 0 {
		buf.WriteString("user-db:user\n")
	} else {
		buf.Write(data)
		if data[len(data)-1] != '\n' {
			buf.WriteByte('\n')
		}
	}
	fmt.Fprintf(&buf, "%s\n", desired)

	// Atomic write: temp file + rename in the same directory.
	if mkdirErr := os.MkdirAll(filepath.Dir(profilePath), 0o755); mkdirErr != nil { //nolint:gosec // G301: system config dir
		return fmt.Errorf("mkdir profile dir: %w", mkdirErr)
	}
	return WriteFileAtomically(profilePath, buf.Bytes())
}

// gvariantIntPrefixes is the set of type-prefix words that GVariant text format
// uses for non-default integer types. int32 ('i') has no prefix and is omitted.
var gvariantIntPrefixes = map[string]struct{}{
	"uint16": {}, "uint32": {}, "uint64": {},
	"int16": {}, "int32": {}, "int64": {},
	"byte": {}, "handle": {},
}

// NormalizeGVariant strips the type prefix from a GVariant integer text value
// so that "uint16 5042" and "5042" compare equal.
// Non-integer values (booleans, strings, arrays) are returned unchanged.
func NormalizeGVariant(v string) string {
	word, rest, found := strings.Cut(v, " ")
	if found {
		if _, ok := gvariantIntPrefixes[word]; ok {
			return strings.TrimSpace(rest)
		}
	}
	return v
}

// CheckDConfCompliance checks whether the current system state matches
// the given policy. It uses gsettings(1) to read current values.
//
// Returns one result per entry. Schema not installed → INAPPLICABLE.
// Value mismatch → NON_COMPLIANT. Match → COMPLIANT.
func CheckDConfCompliance(pol *pb.DConfPolicy, knownSchemas map[string]struct{}) []DConfItemResult {
	var results []DConfItemResult

	for _, e := range pol.GetEntries() {
		sid := e.GetSchemaId()
		key := e.GetKey()

		if _, ok := knownSchemas[sid]; !ok {
			results = append(results, DConfItemResult{
				SchemaID: sid,
				Key:      key,
				Status:   pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE,
				Message:  "schema not installed on this node",
			})
			continue
		}

		args := []string{"get", sid, key}
		out, err := exec.Command("gsettings", args...).Output() //nolint:gosec // G204: args from trusted policy
		if err != nil {
			results = append(results, DConfItemResult{
				SchemaID: sid,
				Key:      key,
				Status:   pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
				Message:  fmt.Sprintf("gsettings get failed: %v", err),
			})
			continue
		}

		current := strings.TrimSpace(string(out))
		want := e.GetValue()

		// Compare normalised forms so that "uint16 5042" and "5042" are equal.
		// This tolerates policies saved before the typed-value UI fix was deployed.
		if NormalizeGVariant(current) == NormalizeGVariant(want) {
			results = append(results, DConfItemResult{
				SchemaID: sid,
				Key:      key,
				Status:   pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
			})
		} else {
			results = append(results, DConfItemResult{
				SchemaID: sid,
				Key:      key,
				Status:   pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
				Message:  fmt.Sprintf("expected %q, got %q", want, current),
			})
		}
	}

	return results
}

// RollupDConfCompliance converts a slice of DConfItemResults into an overall
// ComplianceStatus and summary message.
//
// Rules:
//   - All INAPPLICABLE → INAPPLICABLE
//   - Any ERROR        → ERROR
//   - Any NON_COMPLIANT → NON_COMPLIANT
//   - Otherwise        → COMPLIANT
func RollupDConfCompliance(results []DConfItemResult) (status pb.ComplianceStatus, message string) {
	if len(results) == 0 {
		return pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE, "no entries"
	}

	allInapplicable := true
	var nonCompliant, errors int
	var msgs []string

	for _, r := range results {
		switch r.Status {
		case pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE:
			// continue
		case pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR:
			allInapplicable = false
			errors++
			msgs = append(msgs, fmt.Sprintf("%s/%s: %s", r.SchemaID, r.Key, r.Message))
		case pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT:
			allInapplicable = false
			nonCompliant++
			msgs = append(msgs, fmt.Sprintf("%s/%s: %s", r.SchemaID, r.Key, r.Message))
		default:
			allInapplicable = false
		}
	}

	switch {
	case allInapplicable:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE, "schema not available on this node"
	case errors > 0:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, strings.Join(msgs, "; ")
	case nonCompliant > 0:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT, strings.Join(msgs, "; ")
	default:
		return pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, ""
	}
}
