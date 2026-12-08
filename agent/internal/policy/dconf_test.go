// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/prioritymerge"
)

// ── MergeDConfPolicies ────────────────────────────────────────────────────────

// dconfTestSources binds the policies with rising priorities, so a later
// policy wins over an earlier one.
func dconfTestSources(policies ...*pb.DConfPolicy) []DConfPolicySource {
	sources := make([]DConfPolicySource, 0, len(policies))
	for i, p := range policies {
		name := fmt.Sprintf("policy-%d", i)
		sources = append(sources, DConfPolicySource{
			Source: prioritymerge.Source{ID: name, Name: name, Priority: int32(i)}, //nolint:gosec // G115: small test index
			Policy: p,
		})
	}
	return sources
}

func TestMergeDConfPoliciesTies(t *testing.T) {
	entry := func(key, value string, lock bool) *pb.DConfEntry {
		return &pb.DConfEntry{SchemaId: "org.gnome.desktop.screensaver", Key: key, Value: value, Lock: lock}
	}
	src := func(name string, priority int32, db string, entries ...*pb.DConfEntry) DConfPolicySource {
		return DConfPolicySource{
			Source: prioritymerge.Source{ID: name, Name: name, Priority: priority},
			Policy: &pb.DConfPolicy{DbName: db, Entries: entries},
		}
	}
	tests := []struct {
		name          string
		sources       []DConfPolicySource
		wantValues    map[string]string
		wantDB        string
		wantConflicts []string
	}{
		{
			name: "higher priority wins whatever the order",
			sources: []DConfPolicySource{
				src("high", 20, "", entry("lock-delay", "uint32 30", true)),
				src("low", 10, "", entry("lock-delay", "uint32 600", true), entry("lock-enabled", "true", false)),
			},
			wantValues: map[string]string{"lock-delay": "uint32 30", "lock-enabled": "true"},
			wantDB:     "local",
		},
		{
			name: "same priority and same value",
			sources: []DConfPolicySource{
				src("a", 10, "", entry("lock-delay", "uint32 30", true)),
				src("b", 10, "", entry("lock-delay", "30", true)),
			},
			wantValues: map[string]string{"lock-delay": "uint32 30"},
			wantDB:     "local",
		},
		{
			name: "same priority and different values apply nothing",
			sources: []DConfPolicySource{
				src("b", 10, "", entry("lock-delay", "uint32 600", true), entry("lock-enabled", "true", false)),
				src("a", 10, "", entry("lock-delay", "uint32 30", true)),
			},
			wantValues:    map[string]string{"lock-enabled": "true"},
			wantDB:        "local",
			wantConflicts: []string{"org.gnome.desktop.screensaver/lock-delay: a,b"},
		},
		{
			name: "same value with a different lock is a conflict",
			sources: []DConfPolicySource{
				src("a", 10, "", entry("lock-enabled", "true", true)),
				src("b", 10, "", entry("lock-enabled", "true", false)),
			},
			wantValues:    map[string]string{},
			wantDB:        "local",
			wantConflicts: []string{"org.gnome.desktop.screensaver/lock-enabled: a,b"},
		},
		{
			name: "database names of the same priority that differ fall back to local",
			sources: []DConfPolicySource{
				src("a", 10, "site", entry("lock-enabled", "true", false)),
				src("b", 10, "corp"),
			},
			wantValues:    map[string]string{"lock-enabled": "true"},
			wantDB:        "local",
			wantConflicts: []string{"dconf:database/db_name: a,b"},
		},
		{
			name: "database name of the highest priority",
			sources: []DConfPolicySource{
				src("a", 10, "site"),
				src("b", 20, "corp"),
			},
			wantValues: map[string]string{},
			wantDB:     "corp",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			merged, conflicts := MergeDConfPolicies(tt.sources)
			got := map[string]string{}
			for _, e := range merged.GetEntries() {
				got[e.GetKey()] = e.GetValue()
			}
			if !reflect.DeepEqual(got, tt.wantValues) {
				t.Errorf("values = %v, want %v", got, tt.wantValues)
			}
			if merged.GetDbName() != tt.wantDB {
				t.Errorf("db name = %q, want %q", merged.GetDbName(), tt.wantDB)
			}
			var gotConflicts []string
			for _, c := range conflicts {
				var ids []string
				for _, p := range c.Policies {
					ids = append(ids, p.ID)
				}
				gotConflicts = append(gotConflicts, c.Schema+"/"+c.Key+": "+strings.Join(ids, ","))
			}
			if !reflect.DeepEqual(gotConflicts, tt.wantConflicts) {
				t.Errorf("conflicts = %v, want %v", gotConflicts, tt.wantConflicts)
			}
		})
	}
}

func TestMergeDConfPolicies_Empty(t *testing.T) {
	merged, _ := MergeDConfPolicies(nil)
	if len(merged.GetEntries()) != 0 {
		t.Errorf("expected 0 entries, got %d", len(merged.GetEntries()))
	}
}

func TestMergeDConfPolicies_SinglePolicy(t *testing.T) {
	pol := &pb.DConfPolicy{
		Entries: []*pb.DConfEntry{
			{SchemaId: "org.gnome.desktop.screensaver", Key: "lock-enabled", Value: "true"},
		},
	}
	merged, _ := MergeDConfPolicies(dconfTestSources(pol))
	if len(merged.GetEntries()) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(merged.GetEntries()))
	}
}

func TestMergeDConfPolicies_LaterEntryOverrides(t *testing.T) {
	p1 := &pb.DConfPolicy{
		Entries: []*pb.DConfEntry{
			{SchemaId: "org.gnome.desktop.screensaver", Key: "lock-enabled", Value: "false"},
		},
	}
	p2 := &pb.DConfPolicy{
		Entries: []*pb.DConfEntry{
			{SchemaId: "org.gnome.desktop.screensaver", Key: "lock-enabled", Value: "true"},
		},
	}
	merged, _ := MergeDConfPolicies(dconfTestSources(p1, p2))
	if len(merged.GetEntries()) != 1 {
		t.Fatalf("expected 1 entry after merge, got %d", len(merged.GetEntries()))
	}
	if merged.GetEntries()[0].GetValue() != "true" {
		t.Errorf("expected merged value 'true', got %q", merged.GetEntries()[0].GetValue())
	}
}

func TestMergeDConfPolicies_DifferentKeysPreserved(t *testing.T) {
	p1 := &pb.DConfPolicy{
		Entries: []*pb.DConfEntry{
			{SchemaId: "org.gnome.desktop.screensaver", Key: "lock-enabled", Value: "true"},
		},
	}
	p2 := &pb.DConfPolicy{
		Entries: []*pb.DConfEntry{
			{SchemaId: "org.gnome.desktop.screensaver", Key: "lock-delay", Value: "uint32 300"},
		},
	}
	merged, _ := MergeDConfPolicies(dconfTestSources(p1, p2))
	if len(merged.GetEntries()) != 2 {
		t.Errorf("expected 2 entries, got %d", len(merged.GetEntries()))
	}
}

// ── DConfPolicyToFiles ────────────────────────────────────────────────────────

func TestDConfPolicyToFiles_KeyfileFormat(t *testing.T) {
	pol := &pb.DConfPolicy{
		Entries: []*pb.DConfEntry{
			{SchemaId: "org.gnome.desktop.screensaver", Key: "lock-enabled", Value: "true", Lock: true},
			{SchemaId: "org.gnome.desktop.screensaver", Key: "lock-delay", Value: "uint32 300"},
		},
	}
	keyfile, locksfile := DConfPolicyToFiles(pol)

	kf := string(keyfile)
	if !strings.Contains(kf, "[org/gnome/desktop/screensaver]") {
		t.Errorf("keyfile missing expected section header, got:\n%s", kf)
	}
	if !strings.Contains(kf, "lock-enabled=true") {
		t.Errorf("keyfile missing lock-enabled entry, got:\n%s", kf)
	}
	if !strings.Contains(kf, "lock-delay=uint32 300") {
		t.Errorf("keyfile missing lock-delay entry, got:\n%s", kf)
	}

	lf := string(locksfile)
	if !strings.Contains(lf, "/org/gnome/desktop/screensaver/lock-enabled") {
		t.Errorf("locksfile missing expected lock path, got:\n%s", lf)
	}
	if strings.Contains(lf, "lock-delay") {
		t.Errorf("locksfile should not contain non-locked key lock-delay, got:\n%s", lf)
	}
}

func TestDConfPolicyToFiles_PathOverride(t *testing.T) {
	pol := &pb.DConfPolicy{
		Entries: []*pb.DConfEntry{
			{
				SchemaId: "org.gnome.desktop.screensaver",
				Path:     "/custom/path/",
				Key:      "lock-enabled",
				Value:    "true",
				Lock:     true,
			},
		},
	}
	keyfile, locksfile := DConfPolicyToFiles(pol)

	kf := string(keyfile)
	if !strings.Contains(kf, "[custom/path]") {
		t.Errorf("keyfile should use path override, got:\n%s", kf)
	}

	lf := string(locksfile)
	if !strings.Contains(lf, "/custom/path/lock-enabled") {
		t.Errorf("locksfile should use path override, got:\n%s", lf)
	}
}

func TestDConfPolicyToFiles_EmptyPolicy(t *testing.T) {
	pol := &pb.DConfPolicy{}
	keyfile, locksfile := DConfPolicyToFiles(pol)
	if len(keyfile) != 0 {
		t.Errorf("expected empty keyfile for empty policy, got %d bytes", len(keyfile))
	}
	if len(locksfile) != 0 {
		t.Errorf("expected empty locksfile for empty policy, got %d bytes", len(locksfile))
	}
}

// ── schemaToPath ─────────────────────────────────────────────────────────────

func TestSchemaToPath_DotsToSlashes(t *testing.T) {
	got := schemaToPath("org.gnome.desktop.screensaver", "")
	if got != "org/gnome/desktop/screensaver" {
		t.Errorf("expected 'org/gnome/desktop/screensaver', got %q", got)
	}
}

func TestSchemaToPath_OverrideStripsSlashes(t *testing.T) {
	got := schemaToPath("org.gnome.desktop.screensaver", "/custom/path/")
	if got != "custom/path" {
		t.Errorf("expected 'custom/path', got %q", got)
	}
}

// ── RollupDConfCompliance ─────────────────────────────────────────────────────

func TestRollupDConfCompliance_AllCompliant(t *testing.T) {
	results := []DConfItemResult{
		{Status: pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT},
		{Status: pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT},
	}
	status, _ := RollupDConfCompliance(results)
	if status != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT {
		t.Errorf("expected COMPLIANT, got %v", status)
	}
}

func TestRollupDConfCompliance_AllInapplicable(t *testing.T) {
	results := []DConfItemResult{
		{Status: pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE},
		{Status: pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE},
	}
	status, _ := RollupDConfCompliance(results)
	if status != pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE {
		t.Errorf("expected INAPPLICABLE, got %v", status)
	}
}

func TestRollupDConfCompliance_MixedWithNonCompliant(t *testing.T) {
	results := []DConfItemResult{
		{Status: pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT},
		{Status: pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT, Message: "wrong value"},
	}
	status, msg := RollupDConfCompliance(results)
	if status != pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT {
		t.Errorf("expected NON_COMPLIANT, got %v", status)
	}
	if !strings.Contains(msg, "wrong value") {
		t.Errorf("expected message to contain 'wrong value', got %q", msg)
	}
}

func TestRollupDConfCompliance_ErrorTakesPrecedence(t *testing.T) {
	results := []DConfItemResult{
		{Status: pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT},
		{Status: pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, Message: "exec failed"},
	}
	status, _ := RollupDConfCompliance(results)
	if status != pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR {
		t.Errorf("expected ERROR, got %v", status)
	}
}

func TestRollupDConfCompliance_Empty(t *testing.T) {
	status, _ := RollupDConfCompliance(nil)
	if status != pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE {
		t.Errorf("expected INAPPLICABLE for empty results, got %v", status)
	}
}

// ── ScanGSettingsSchemasFrom ──────────────────────────────────────────────────

func TestScanGSettingsSchemasFrom_NonExistentDir(t *testing.T) {
	schemas, err := ScanGSettingsSchemasFrom("/nonexistent/path")
	if err != nil {
		t.Fatalf("expected nil error for missing dir, got: %v", err)
	}
	if len(schemas) != 0 {
		t.Errorf("expected 0 schemas, got %d", len(schemas))
	}
}

func TestScanGSettingsSchemasFrom_ValidSchema(t *testing.T) {
	dir := t.TempDir()
	xmlData := `<schemalist>
  <schema id="org.gnome.desktop.screensaver" path="/org/gnome/desktop/screensaver/">
    <key name="lock-enabled" type="b">
      <default>true</default>
      <summary>Lock on activation</summary>
      <description>Set this to TRUE to lock the screen when the screensaver goes active.</description>
    </key>
    <key name="lock-delay" type="u">
      <default>uint32 0</default>
      <summary>Time before locking</summary>
      <range min="0" max="2147483647"/>
    </key>
  </schema>
</schemalist>`
	if err := os.WriteFile(filepath.Join(dir, "org.gnome.desktop.gschema.xml"), []byte(xmlData), 0o644); err != nil {
		t.Fatal(err)
	}

	schemas, err := ScanGSettingsSchemasFrom(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(schemas) != 1 {
		t.Fatalf("expected 1 schema, got %d", len(schemas))
	}

	s := schemas[0]
	if s.GetSchemaId() != "org.gnome.desktop.screensaver" {
		t.Errorf("unexpected schema_id: %s", s.GetSchemaId())
	}
	if s.GetPath() != "/org/gnome/desktop/screensaver/" {
		t.Errorf("unexpected path: %s", s.GetPath())
	}
	if s.GetRelocatable() {
		t.Error("expected non-relocatable schema")
	}
	if len(s.GetKeys()) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(s.GetKeys()))
	}

	lockKey := s.GetKeys()[0]
	if lockKey.GetName() != "lock-enabled" {
		t.Errorf("unexpected key name: %s", lockKey.GetName())
	}
	if lockKey.GetType() != "b" {
		t.Errorf("unexpected key type: %s", lockKey.GetType())
	}
	if lockKey.GetSummary() != "Lock on activation" {
		t.Errorf("unexpected summary: %s", lockKey.GetSummary())
	}

	rangeKey := s.GetKeys()[1]
	if rangeKey.GetRangeMin() != "0" {
		t.Errorf("unexpected range_min: %s", rangeKey.GetRangeMin())
	}
	if rangeKey.GetRangeMax() != "2147483647" {
		t.Errorf("unexpected range_max: %s", rangeKey.GetRangeMax())
	}
}

func TestScanGSettingsSchemasFrom_EnumResolution(t *testing.T) {
	dir := t.TempDir()
	xmlData := `<schemalist>
  <enum id="org.gnome.desktop.GDesktopColorScheme">
    <value nick="default" value="0"/>
    <value nick="prefer-dark" value="1"/>
    <value nick="prefer-light" value="2"/>
  </enum>
  <schema id="org.gnome.desktop.interface" path="/org/gnome/desktop/interface/">
    <key name="color-scheme" enum="org.gnome.desktop.GDesktopColorScheme">
      <default>'default'</default>
      <summary>Color scheme</summary>
    </key>
  </schema>
</schemalist>`
	if err := os.WriteFile(filepath.Join(dir, "org.gnome.desktop.interface.gschema.xml"), []byte(xmlData), 0o644); err != nil {
		t.Fatal(err)
	}

	schemas, err := ScanGSettingsSchemasFrom(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(schemas) != 1 {
		t.Fatalf("expected 1 schema, got %d", len(schemas))
	}

	key := schemas[0].GetKeys()[0]
	if key.GetType() != "s" {
		t.Errorf("enum key should have type 's', got %q", key.GetType())
	}
	if len(key.GetEnumValues()) != 3 {
		t.Errorf("expected 3 enum values, got %d", len(key.GetEnumValues()))
	}
	if key.GetEnumValues()[1].GetNick() != "prefer-dark" {
		t.Errorf("expected nick 'prefer-dark', got %q", key.GetEnumValues()[1].GetNick())
	}
}

func TestScanGSettingsSchemasFrom_RelocatableSchema(t *testing.T) {
	dir := t.TempDir()
	xmlData := `<schemalist>
  <schema id="org.gnome.desktop.notifications.application">
    <key name="enable" type="b">
      <default>true</default>
      <summary>Enable</summary>
    </key>
  </schema>
</schemalist>`
	if err := os.WriteFile(filepath.Join(dir, "test.gschema.xml"), []byte(xmlData), 0o644); err != nil {
		t.Fatal(err)
	}

	schemas, err := ScanGSettingsSchemasFrom(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(schemas) != 1 {
		t.Fatalf("expected 1 schema, got %d", len(schemas))
	}
	if !schemas[0].GetRelocatable() {
		t.Error("expected schema with no path to be relocatable")
	}
}
