// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// sssProtectedHeader builds a Clevis sss JWE protected header over child
// protected headers. owner tags the children's compact JWEs so a fake can
// tell which slot a share belongs to.
func sssProtectedHeader(threshold uint32, owner int, children ...string) string {
	jwes := make([]string, 0, len(children))
	for _, c := range children {
		jwes = append(jwes, fmt.Sprintf("%s.k%d.iv.ct.tag", c, owner))
	}
	return b64url(map[string]interface{}{
		"alg": "dir",
		"enc": "A256GCM",
		"clevis": map[string]interface{}{
			"pin": "sss",
			"sss": map[string]interface{}{"t": threshold, "p": "AA", "jwe": jwes},
		},
	})
}

// testTangThumbprint is the signing thumbprint of tangProtectedHeader(_, "sX", "sY").
func testTangThumbprint(t *testing.T) string {
	t.Helper()
	thp, err := jwkThumbprint(&clevisJWK{Kty: "EC", Crv: "P-521", X: "sX", Y: "sY"})
	if err != nil {
		t.Fatal(err)
	}
	return thp
}

func TestCombinedPinConfig(t *testing.T) {
	one := []*pb.TangServer{{Url: "http://tang1.corp", Thumbprint: "thp1"}}
	two := []*pb.TangServer{one[0], {Url: "http://tang2.corp", Thumbprint: "thp2"}}

	got, err := combinedPinConfig(one, 0, []uint32{7})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"pins":{"tang":{"url":"http://tang1.corp","thp":"thp1"},"tpm2":{"pcr_bank":"sha256","pcr_ids":"7"}},"t":2}`
	if got != want {
		t.Errorf("one server:\n got %s\nwant %s", got, want)
	}

	// Several servers stay behind their own threshold: next to tpm2 in one
	// list, two of them would unlock without the TPM.
	got, err = combinedPinConfig(two, 1, []uint32{7, 14})
	if err != nil {
		t.Fatal(err)
	}
	want = `{"pins":{"sss":{"pins":{"tang":[{"url":"http://tang1.corp","thp":"thp1"},{"url":"http://tang2.corp","thp":"thp2"}]},"t":1},` +
		`"tpm2":{"pcr_bank":"sha256","pcr_ids":"7,14"}},"t":2}`
	if got != want {
		t.Errorf("two servers:\n got %s\nwant %s", got, want)
	}

	if _, err := combinedPinConfig(one, 0, nil); err == nil {
		t.Error("an empty PCR list was accepted")
	}
	if _, err := combinedPinConfig(nil, 0, []uint32{7}); err == nil {
		t.Error("an empty server list was accepted")
	}
}

func TestCombinedBindingCurrent(t *testing.T) {
	thp := testTangThumbprint(t)
	tang1 := tangProtectedHeader("http://tang1.corp", "sX", "sY")
	tang2 := tangProtectedHeader("http://tang2.corp", "sX", "sY")
	tpm7 := tpm2ProtectedHeader("sha256", "7")
	one := []*pb.TangServer{{Url: "http://tang1.corp", Thumbprint: thp}}
	two := []*pb.TangServer{{Url: "http://tang1.corp", Thumbprint: thp}, {Url: "http://tang2.corp", Thumbprint: thp}}
	nested := func(threshold uint32) string { return sssProtectedHeader(threshold, 1, tang1, tang2) }

	tests := []struct {
		name      string
		protected string
		servers   []*pb.TangServer
		threshold uint32
		pcrs      []uint32
		want      bool
	}{
		{"tpm2 and one server", sssProtectedHeader(2, 1, tpm7, tang1), one, 0, []uint32{7}, true},
		{"other PCRs wanted", sssProtectedHeader(2, 1, tpm7, tang1), one, 0, []uint32{7, 14}, false},
		{"other server wanted", sssProtectedHeader(2, 1, tpm7, tang2), one, 0, []uint32{7}, false},
		{"other signing key wanted", sssProtectedHeader(2, 1, tpm7, tang1),
			[]*pb.TangServer{{Url: "http://tang1.corp", Thumbprint: "rotated"}}, 0, []uint32{7}, false},
		{"either pin is enough", sssProtectedHeader(1, 1, tpm7, tang1), one, 0, []uint32{7}, false},
		{"SHA-1 bank", sssProtectedHeader(2, 1, tpm2ProtectedHeader("sha1", "7"), tang1), one, 0, []uint32{7}, false},
		{"tpm2 and a server set", sssProtectedHeader(2, 1, tpm7, nested(1)), two, 1, []uint32{7}, true},
		{"tpm2 and a server set, default threshold", sssProtectedHeader(2, 1, tpm7, nested(1)), two, 0, []uint32{7}, true},
		{"server set with another threshold", sssProtectedHeader(2, 1, tpm7, nested(1)), two, 2, []uint32{7}, false},
		{"any two of tpm2 and two servers", sssProtectedHeader(2, 1, tpm7, tang1, tang2), two, 1, []uint32{7}, false},
		{"servers only", sssProtectedHeader(2, 1, tang1, tang2), two, 2, []uint32{7}, false},
		{"plain tang", tang1, one, 0, []uint32{7}, false},
		{"plain tpm2", tpm7, one, 0, []uint32{7}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, err := ParseHeader(headerFixture(slot(1, "pbkdf2", "sha512", "c2FsdDE="), clevisToken(0, 1, tt.protected)), testUUID)
			if err != nil {
				t.Fatalf("ParseHeader: %v", err)
			}
			s := h.FindSlot(1)
			if got := CombinedBindingCurrent(s, tt.servers, tt.threshold, tt.pcrs); got != tt.want {
				t.Errorf("current = %v, want %v (slot %+v)", got, tt.want, s)
			}
			if tt.want && !strings.HasPrefix(s.ClevisTPM2Share, tpm7+".") {
				t.Errorf("TPM2 share = %q", s.ClevisTPM2Share)
			}
			// Neither single-factor protector claims a combined binding.
			if tt.want && (IsClevisTPM2Slot(s) || TangBindingCurrent(s, tt.servers, tt.threshold)) {
				t.Error("a combined binding counts as a single-factor binding")
			}
		})
	}
}

// fakeCombined emulates cryptsetup and clevis over in-memory keyslots.
type fakeCombined struct {
	t *testing.T
	// clevis maps a keyslot index to its Clevis protected header; systemd
	// lists the keyslots with a systemd-tpm2 token.
	clevis  map[int]string
	systemd map[int]bool
	// tpmBroken lists the slots whose TPM share no longer unseals.
	tpmBroken map[int]bool
	// tangDown makes every `clevis luks pass` fail.
	tangDown     bool
	orphanTokens map[int]bool
	bindFails    bool
	unbindFails  bool
	calls        []string
	bindStdin    string
}

func (f *fakeCombined) header() string {
	ks := []string{slot(0, "argon2id", "sha256", "c2FsdDA=")}
	var tokens []string
	for idx, protected := range f.clevis {
		ks = append(ks, slot(idx, "pbkdf2", "sha512", "c2FsdDE="))
		tokens = append(tokens, clevisToken(idx, idx, protected))
	}
	for idx := range f.systemd {
		ks = append(ks, slot(idx, "pbkdf2", "sha512", "c2FsdDI="))
		tokens = append(tokens, fmt.Sprintf(`"%d": {"type": "systemd-tpm2", "keyslots": ["%d"], "tpm2-pcrs": [7]}`, idx, idx))
	}
	// A wiped slot leaves its token behind without a keyslot, as cryptsetup does.
	for idx := range f.orphanTokens {
		tokens = append(tokens, fmt.Sprintf(`"%d": {"type": "systemd-tpm2", "keyslots": [], "tpm2-pcrs": [7]}`, idx))
	}
	return string(headerFixture(strings.Join(ks, ","), strings.Join(tokens, ",")))
}

// protectedFor turns a pin config, as passed to `clevis luks bind`, into
// the protected header Clevis would store for it.
func (f *fakeCombined) protectedFor(owner int, pin string, cfg json.RawMessage) string {
	switch pin {
	case "tpm2":
		var c struct {
			Bank string `json:"pcr_bank"`
			IDs  string `json:"pcr_ids"`
		}
		if err := json.Unmarshal(cfg, &c); err != nil {
			f.t.Fatalf("tpm2 config %s: %v", cfg, err)
		}
		return tpm2ProtectedHeader(c.Bank, c.IDs)
	case "tang":
		var c struct {
			URL string `json:"url"`
			Thp string `json:"thp"`
		}
		if err := json.Unmarshal(cfg, &c); err != nil || c.Thp == "" {
			f.t.Fatalf("tang config %s: %v", cfg, err)
		}
		return tangProtectedHeader(c.URL, "sX", "sY")
	case "sss":
		var c struct {
			T    uint32                     `json:"t"`
			Pins map[string]json.RawMessage `json:"pins"`
		}
		if err := json.Unmarshal(cfg, &c); err != nil {
			f.t.Fatalf("sss config %s: %v", cfg, err)
		}
		var children []string
		for name, raw := range c.Pins {
			var list []json.RawMessage
			if json.Unmarshal(raw, &list) != nil {
				list = []json.RawMessage{raw}
			}
			for _, one := range list {
				children = append(children, f.protectedFor(owner, name, one))
			}
		}
		return sssProtectedHeader(c.T, owner, children...)
	}
	f.t.Fatalf("unexpected pin %q", pin)
	return ""
}

func (f *fakeCombined) run(_ context.Context, req *runRequest) (*runResult, error) {
	f.calls = append(f.calls, strings.Join(append([]string{req.Name}, req.Args...), " "))
	slotArg := func(flag string) int {
		i := slices.Index(req.Args, flag)
		var n int
		if i < 0 || i+1 >= len(req.Args) {
			f.t.Fatalf("no %s in %v", flag, req.Args)
		}
		if _, err := fmt.Sscanf(req.Args[i+1], "%d", &n); err != nil {
			f.t.Fatalf("slot argument: %v", err)
		}
		return n
	}
	fail := &runResult{Stderr: "failed"}
	switch {
	case req.Name == "cryptsetup" && req.Args[0] == "luksDump":
		return &runResult{Stdout: f.header()}, nil
	case req.Name == "cryptsetup" && slices.Contains(req.Args, "luksKillSlot"):
		var n int
		if _, err := fmt.Sscanf(req.Args[len(req.Args)-1], "%d", &n); err != nil || !f.systemd[n] {
			f.t.Fatalf("luksKillSlot on %v", req.Args)
		}
		delete(f.systemd, n)
		if f.orphanTokens == nil {
			f.orphanTokens = map[int]bool{}
		}
		f.orphanTokens[n] = true
		return &runResult{}, nil
	case req.Name == "cryptsetup" && req.Args[0] == "token" && req.Args[1] == "remove":
		var n int
		if _, err := fmt.Sscanf(req.Args[3], "%d", &n); err != nil || !f.orphanTokens[n] {
			f.t.Fatalf("token remove on %v", req.Args)
		}
		delete(f.orphanTokens, n)
		return &runResult{}, nil
	case req.Name == "clevis" && req.Args[0] == "decrypt":
		parts := strings.Split(string(req.Stdin), ".")
		var owner int
		if len(parts) != 5 || !strings.HasPrefix(parts[0], tpm2ProtectedHeader("sha256", "7")[:8]) {
			f.t.Fatalf("clevis decrypt got %q", req.Stdin)
		}
		if _, err := fmt.Sscanf(parts[1], "k%d", &owner); err != nil {
			f.t.Fatalf("share owner: %v", err)
		}
		if f.tpmBroken[owner] {
			return fail, errors.New("exit status 1")
		}
		return &runResult{Stdout: "share"}, nil
	case req.Name == "clevis" && req.Args[1] == "bind":
		f.bindStdin = string(req.Stdin)
		if f.bindFails {
			return fail, errors.New("exit status 1")
		}
		next := 1
		for f.clevis[next] != "" || f.systemd[next] {
			next++
		}
		pin, cfg := req.Args[len(req.Args)-2], req.Args[len(req.Args)-1]
		f.clevis[next] = f.protectedFor(next, pin, json.RawMessage(cfg))
		return &runResult{}, nil
	case req.Name == "clevis" && req.Args[1] == "pass":
		if n := slotArg("-s"); f.tangDown || f.tpmBroken[n] || f.clevis[n] == "" {
			return fail, errors.New("exit status 1")
		}
		return &runResult{Stdout: "slot-passphrase\n"}, nil
	case req.Name == "clevis" && req.Args[1] == "unbind":
		if f.unbindFails {
			return fail, errors.New("exit status 1")
		}
		n := slotArg("-s")
		delete(f.clevis, n)
		delete(f.tpmBroken, n)
		return &runResult{}, nil
	}
	f.t.Fatalf("unexpected command %s %v", req.Name, req.Args)
	return nil, nil
}

func TestEnforceCombined(t *testing.T) {
	thp := testTangThumbprint(t)
	tang1 := tangProtectedHeader("http://tang1.corp", "sX", "sY")
	tang2 := tangProtectedHeader("http://tang2.corp", "sX", "sY")
	tpm7 := tpm2ProtectedHeader("sha256", "7")
	combined := func(owner int) string { return sssProtectedHeader(2, owner, tpm7, tang1) }
	one := []*pb.TangServer{{Url: "http://tang1.corp", Thumbprint: thp}}
	two := []*pb.TangServer{{Url: "http://tang1.corp", Thumbprint: thp}, {Url: "http://tang2.corp", Thumbprint: thp}}
	const (
		compliant    = pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT
		nonCompliant = pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT
		failed       = pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR
	)
	off := false
	tests := []struct {
		name        string
		clevis      map[int]string
		systemd     map[int]bool
		tpmBroken   map[int]bool
		servers     []*pb.TangServer
		autoReseal  *bool
		tangDown    bool
		bindFails   bool
		unbindFails bool
		noKey       bool
		noClevis    bool
		noTPM       bool
		external    string
		resealed    bool
		tight       bool // no room in the metadata area for a second binding
		want        pb.ComplianceStatus
		wantClevis  []int
		wantSystemd []int
		wantBind    bool
		roomFirst   bool // the old binding goes before the bind
	}{
		{name: "first bind", want: compliant, wantClevis: []int{1}, wantBind: true},
		{name: "first bind with a server set", servers: two, want: compliant, wantClevis: []int{1}, wantBind: true},
		{name: "current and healthy", clevis: map[int]string{1: combined(1)}, want: compliant, wantClevis: []int{1}},
		{name: "current, Tang unreachable", clevis: map[int]string{1: combined(1)}, tangDown: true, want: compliant, wantClevis: []int{1}},
		{name: "single-factor slots are replaced",
			clevis: map[int]string{1: tang1, 2: tpm7}, systemd: map[int]bool{3: true},
			want: compliant, wantClevis: []int{4}, wantBind: true},
		{name: "single-factor slots next to a current binding are removed",
			clevis: map[int]string{1: combined(1), 2: tang1}, systemd: map[int]bool{3: true},
			want: compliant, wantClevis: []int{1}},
		{name: "any two of three is replaced", servers: two,
			clevis: map[int]string{1: sssProtectedHeader(2, 1, tpm7, tang1, tang2)},
			want:   compliant, wantClevis: []int{2}, wantBind: true},
		{name: "server changed", clevis: map[int]string{1: sssProtectedHeader(2, 1, tpm7, tang2)},
			want: compliant, wantClevis: []int{2}, wantBind: true},
		{name: "reseal after a PCR change", clevis: map[int]string{1: combined(1)}, tpmBroken: map[int]bool{1: true},
			want: compliant, wantClevis: []int{2}, wantBind: true},
		{name: "reseal switched off", clevis: map[int]string{1: combined(1)}, tpmBroken: map[int]bool{1: true},
			autoReseal: &off, want: nonCompliant, wantClevis: []int{1}},
		{name: "reseal once per boot", clevis: map[int]string{1: combined(1)}, tpmBroken: map[int]bool{1: true},
			resealed: true, want: nonCompliant, wantClevis: []int{1}},
		{name: "no key credential", systemd: map[int]bool{1: true}, noKey: true, want: failed, wantSystemd: []int{1}},
		{name: "clevis missing", clevis: map[int]string{1: tang1}, noClevis: true, want: nonCompliant, wantClevis: []int{1}},
		{name: "no TPM", clevis: map[int]string{1: tang1}, noTPM: true, want: nonCompliant, wantClevis: []int{1}},
		{name: "TPM managed elsewhere", clevis: map[int]string{1: tang1}, external: "ubuntu-fde", want: nonCompliant, wantClevis: []int{1}},
		{name: "bind fails, single-factor slots kept", clevis: map[int]string{1: tang1}, systemd: map[int]bool{2: true},
			bindFails: true, want: failed, wantClevis: []int{1}, wantSystemd: []int{2}, wantBind: true},
		{name: "new binding does not verify and is taken off again", clevis: map[int]string{1: tang1}, systemd: map[int]bool{2: true},
			tangDown: true, want: failed, wantClevis: []int{1}, wantSystemd: []int{2}, wantBind: true},
		{name: "a single-factor slot cannot be removed", clevis: map[int]string{1: combined(1), 2: tang1},
			unbindFails: true, want: nonCompliant, wantClevis: []int{1, 2}},
		{name: "no room: the old binding goes first", clevis: map[int]string{1: sssProtectedHeader(2, 1, tpm7, tang2)},
			tight: true, want: compliant, wantClevis: []int{1}, wantBind: true, roomFirst: true},
		{name: "no room: a dead binding goes first", clevis: map[int]string{1: combined(1)}, tpmBroken: map[int]bool{1: true},
			tight: true, want: compliant, wantClevis: []int{1}, wantBind: true, roomFirst: true},
		{name: "no room and Tang unreachable: nothing is removed", clevis: map[int]string{1: sssProtectedHeader(2, 1, tpm7, tang2)},
			tight: true, tangDown: true, want: failed, wantClevis: []int{1}},
		{name: "no room and nothing to remove", tight: true, want: nonCompliant},
		{name: "no room, bind fails after the old binding went", clevis: map[int]string{1: sssProtectedHeader(2, 1, tpm7, tang2)},
			tight: true, bindFails: true, want: failed, wantBind: true, roomFirst: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			origReach := tangReachable
			t.Cleanup(func() { tangReachable = origReach })
			tangReachable = func(context.Context, []*pb.TangServer) bool { return !tt.tangDown }
			fake := &fakeCombined{t: t, clevis: tt.clevis, systemd: tt.systemd, tpmBroken: tt.tpmBroken,
				tangDown: tt.tangDown, bindFails: tt.bindFails, unbindFails: tt.unbindFails}
			if fake.clevis == nil {
				fake.clevis = map[int]string{}
			}
			if fake.systemd == nil {
				fake.systemd = map[int]bool{}
			}
			origRun, origLook, origRoot := runCommand, lookPath, fsRoot
			t.Cleanup(func() { runCommand, lookPath, fsRoot = origRun, origLook, origRoot })
			runCommand = fake.run
			lookPath = func(file string) error {
				if tt.noClevis && file == "clevis" {
					return errors.New("not found")
				}
				return nil
			}
			fsRoot = t.TempDir()
			bootIDPath := filepath.Join(fsRoot, "proc", "sys", "kernel", "random", "boot_id")
			if err := os.MkdirAll(filepath.Dir(bootIDPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(bootIDPath, []byte("boot-1\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			cfg := &Config{Clevis: "clevis", Cryptsetup: "cryptsetup", RunDir: filepath.Join(t.TempDir(), "run")}
			state := &State{Volumes: map[string]*VolumeState{}}
			if tt.resealed {
				markResealed(testUUID, state)
			}
			header, err := ParseHeader([]byte(fake.header()), testUUID)
			if err != nil {
				t.Fatalf("ParseHeader: %v", err)
			}
			if tt.tight {
				header.JSONAreaFree = 512
			}
			vi := &VolumeInfo{Volume: &Volume{LuksUUID: testUUID, DevicePath: "/dev/vda3"}, Header: header}
			servers := tt.servers
			if servers == nil {
				servers = one
			}
			pol := &pb.DiskEncryptionPolicy{
				Tpm2: &pb.Tpm2Protector{Enabled: true, AutoReseal: tt.autoReseal},
				Tang: &pb.TangProtector{Enabled: true, RequireTpm2Too: true, Servers: servers},
			}
			inv := &Inventory{
				Platform:          &Platform{TPM2Present: !tt.noTPM, InitramfsGenerator: "dracut"},
				ExternallyManaged: tt.external,
			}
			cred := &Credential{Key: []byte("recovery-key"), Source: "test"}
			if tt.noKey {
				cred = &Credential{TokenType: "systemd-tpm2"}
			}

			items := enforceCombined(context.Background(), cfg, pol, vi, header, cred, inv, state)
			if len(items) != 2 || items[0].SchemaID != "luks:tang" || items[1].SchemaID != "luks:tpm2" {
				t.Fatalf("items = %+v", items)
			}
			for _, it := range items {
				if it.Status != tt.want {
					t.Errorf("%s = %v (%s), want %v", it.SchemaID, it.Status, it.Message, tt.want)
				}
			}

			var gotClevis, gotSystemd []int
			for idx := range fake.clevis {
				gotClevis = append(gotClevis, idx)
			}
			for idx := range fake.systemd {
				gotSystemd = append(gotSystemd, idx)
			}
			slices.Sort(gotClevis)
			slices.Sort(gotSystemd)
			if !slices.Equal(gotClevis, tt.wantClevis) {
				t.Errorf("clevis bindings afterwards = %v, want %v", gotClevis, tt.wantClevis)
			}
			if len(fake.orphanTokens) != 0 {
				t.Errorf("tokens of wiped TPM2 slots were left behind: %v", fake.orphanTokens)
			}
			if !slices.Equal(gotSystemd, tt.wantSystemd) {
				t.Errorf("systemd TPM2 slots afterwards = %v, want %v", gotSystemd, tt.wantSystemd)
			}
			if tt.want == compliant {
				after, err := ParseHeader([]byte(fake.header()), testUUID)
				if err != nil {
					t.Fatal(err)
				}
				left := after.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_CLEVIS)
				if len(left) != 1 || !CombinedBindingCurrent(left[0], servers, 0, []uint32{7}) {
					t.Errorf("the remaining binding is not the combined one: %+v", left)
				}
			}
			bound := slices.ContainsFunc(fake.calls, func(c string) bool { return strings.HasPrefix(c, "clevis luks bind") })
			if bound != tt.wantBind {
				t.Errorf("bind attempted = %v, want %v (%v)", bound, tt.wantBind, fake.calls)
			}
			isCall := func(prefix string) func(string) bool {
				return func(c string) bool { return strings.HasPrefix(c, prefix) }
			}
			unbindAt := slices.IndexFunc(fake.calls, isCall("clevis luks unbind"))
			bindAt := slices.IndexFunc(fake.calls, isCall("clevis luks bind"))
			if tt.roomFirst && (unbindAt < 0 || unbindAt > bindAt) {
				t.Errorf("the old binding was not removed before the bind: %v", fake.calls)
			}
			if !tt.roomFirst && bindAt >= 0 && unbindAt >= 0 && unbindAt < bindAt && !tt.tangDown {
				t.Errorf("a binding was removed before the new one existed: %v", fake.calls)
			}
			if bound && fake.bindStdin != "recovery-key" {
				t.Errorf("bind credential on stdin = %q", fake.bindStdin)
			}
			for _, c := range fake.calls {
				if strings.Contains(c, "recovery-key") {
					t.Errorf("the credential leaked into a command line: %s", c)
				}
			}
		})
	}
}

func TestNeedsClevisBind(t *testing.T) {
	thp := testTangThumbprint(t)
	tang1 := tangProtectedHeader("http://tang1.corp", "sX", "sY")
	tpm7 := tpm2ProtectedHeader("sha256", "7")
	servers := []*pb.TangServer{{Url: "http://tang1.corp", Thumbprint: thp}}
	tangOn := &pb.TangProtector{Enabled: true, Servers: servers}
	both := &pb.TangProtector{Enabled: true, Servers: servers, RequireTpm2Too: true}
	tpmOn := &pb.Tpm2Protector{Enabled: true}
	tests := []struct {
		name      string
		pol       *pb.DiskEncryptionPolicy
		generator string
		protected []string
		want      bool
	}{
		{"nothing wanted", &pb.DiskEncryptionPolicy{}, "dracut", nil, false},
		{"tang missing", &pb.DiskEncryptionPolicy{Tang: tangOn}, "dracut", nil, true},
		{"tang present", &pb.DiskEncryptionPolicy{Tang: tangOn}, "dracut", []string{tang1}, false},
		{"systemd TPM2 needs no key", &pb.DiskEncryptionPolicy{Tpm2: tpmOn}, "dracut", nil, false},
		{"clevis TPM2 missing", &pb.DiskEncryptionPolicy{Tpm2: tpmOn}, "initramfs-tools", nil, true},
		{"clevis TPM2 present", &pb.DiskEncryptionPolicy{Tpm2: tpmOn}, "initramfs-tools", []string{tpm7}, false},
		{"combined missing next to both single slots", &pb.DiskEncryptionPolicy{Tpm2: tpmOn, Tang: both}, "dracut", []string{tang1, tpm7}, true},
		{"combined present", &pb.DiskEncryptionPolicy{Tpm2: tpmOn, Tang: both}, "dracut",
			[]string{sssProtectedHeader(2, 1, tpm7, tang1)}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ks := []string{slot(0, "argon2id", "sha256", "c2FsdDA=")}
			var tokens []string
			for i, p := range tt.protected {
				ks = append(ks, slot(i+1, "pbkdf2", "sha512", "c2FsdDE="))
				tokens = append(tokens, clevisToken(i, i+1, p))
			}
			header, err := ParseHeader(headerFixture(strings.Join(ks, ","), strings.Join(tokens, ",")), testUUID)
			if err != nil {
				t.Fatal(err)
			}
			inv := &Inventory{Platform: &Platform{TPM2Present: true, InitramfsGenerator: tt.generator}}
			if got := needsClevisBind(tt.pol, header, inv); got != tt.want {
				t.Errorf("needsClevisBind = %v, want %v", got, tt.want)
			}
		})
	}
}
