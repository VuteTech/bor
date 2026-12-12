// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Unlocks tells, per LUKS UUID, how each volume was unlocked in the
// running boot.
type Unlocks struct {
	// BootID is the kernel boot id the methods belong to.
	BootID  string
	Methods map[string]pb.LuksUnlockMethod
}

// Method returns the unlock method of a volume.
func (u *Unlocks) Method(luksUUID string) pb.LuksUnlockMethod {
	if u == nil {
		return pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_UNSPECIFIED
	}
	return u.Methods[strings.ToLower(luksUUID)]
}

// passwordAgentUnits forward a passphrase prompt to a person at boot.
var passwordAgentUnits = []string{
	"systemd-ask-password-plymouth.service",
	"systemd-ask-password-console.service",
}

// journalEntry is the part of a journal record the unlock detection reads.
type journalEntry struct {
	Message    journalText `json:"MESSAGE"`
	Identifier string      `json:"SYSLOG_IDENTIFIER"`
	Cmdline    journalText `json:"_CMDLINE"`
	Unit       string      `json:"UNIT"`
	JobType    string      `json:"JOB_TYPE"`
	JobResult  string      `json:"JOB_RESULT"`
}

// journalText is a journal field that journalctl prints as a string, or as
// an array of bytes when it is not valid UTF-8 (then it is ignored).
type journalText string

func (t *journalText) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*t = journalText(s)
	}
	return nil
}

// DetectUnlocks reads the journal of the running boot and tells how the
// volumes were unlocked. Best effort: on systems that unlock before the
// journal runs (initramfs-tools) every volume stays unspecified.
//
// systemd-cryptsetup logs its "Set cipher" line only after the LUKS2 token
// plugins failed to open the volume. It then tries the TPM2 named in
// crypttab (tpm2-device=) and, when that fails too, asks for a passphrase.
// The prompt is answered by Clevis, which logs the unlock, or by a person
// through a password agent.
//
// A TPM2 unlock, through a token plugin or through crypttab, logs nothing
// of its own. It is recognised by what is missing: the journal holds the
// whole start of the volume's systemd-cryptsetup unit, and no password
// agent was started in the boot, so nobody was asked for anything.
func DetectUnlocks(ctx context.Context, volumes []*Volume) *Unlocks {
	// The boot journal of a volume does not change once it is unlocked, and
	// the inventory is built several times per sync: read it once per set
	// of volumes.
	key := ""
	for _, v := range volumes {
		key += strings.ToLower(v.LuksUUID) + "/" + v.MappingName + " "
	}
	unlockCache.Lock()
	defer unlockCache.Unlock()
	if unlockCache.result != nil && unlockCache.key == key {
		return unlockCache.result
	}
	u := detectUnlocks(ctx, volumes)
	if u.BootID != "" {
		unlockCache.key, unlockCache.result = key, u
	}
	return u
}

var unlockCache struct {
	sync.Mutex
	key    string
	result *Unlocks
}

func detectUnlocks(ctx context.Context, volumes []*Volume) *Unlocks {
	u := &Unlocks{Methods: map[string]pb.LuksUnlockMethod{}}
	raw, err := os.ReadFile(rooted("/proc/sys/kernel/random/boot_id"))
	if err != nil {
		return u
	}
	u.BootID = strings.TrimSpace(string(raw))
	if lookPath("journalctl") != nil {
		return u
	}

	fields := "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_CMDLINE,UNIT,JOB_TYPE,JOB_RESULT"
	crypt, err := runCommand(ctx, &runRequest{
		Name:    "journalctl",
		Args:    []string{"-b", "-o", "json", "--no-pager", fields, "-t", "systemd-cryptsetup", "-t", "clevis-luks-askpass"},
		Timeout: 30 * time.Second,
	})
	if err != nil {
		return u
	}
	// What the service manager logged about the password agents and about
	// the unit of every volume.
	units := append([]string{}, passwordAgentUnits...)
	for _, v := range volumes {
		if v.LuksUUID != "" && v.MappingName != "" {
			units = append(units, cryptsetupUnit(v.MappingName))
		}
	}
	unitArgs := []string{"-b", "-o", "json", "--no-pager", fields}
	for i, unit := range units {
		if i > 0 {
			unitArgs = append(unitArgs, "+")
		}
		unitArgs = append(unitArgs, "_PID=1", "UNIT="+unit)
	}
	jobs, err := runCommand(ctx, &runRequest{Name: "journalctl", Args: unitArgs, Timeout: 30 * time.Second})
	if err != nil {
		return u
	}

	prompted := false
	// The start of a unit is logged twice: when the job begins (no result
	// yet) and when it ends. Both have to be there: the journal drops its
	// oldest entries first, so everything in between is there as well.
	began, done := map[string]bool{}, map[string]bool{}
	for _, e := range parseJournal(jobs.Stdout) {
		if e.JobType != "start" {
			continue
		}
		switch {
		case slices.Contains(passwordAgentUnits, e.Unit):
			prompted = true
		case e.JobResult == "":
			began[e.Unit] = true
		case e.JobResult == "done":
			done[e.Unit] = true
		}
	}
	entries := parseJournal(crypt.Stdout)
	for _, v := range volumes {
		if v.LuksUUID == "" {
			continue
		}
		uuid := strings.ToLower(v.LuksUUID)
		fellBack, clevis := false, false
		for _, e := range entries {
			msg := string(e.Message)
			switch e.Identifier {
			case "systemd-cryptsetup":
				if strings.HasPrefix(msg, "Set cipher ") && cmdlineNamesVolume(string(e.Cmdline), v) {
					fellBack = true
				}
			case "clevis-luks-askpass":
				if strings.HasPrefix(msg, "Unlocked ") && strings.Contains(strings.ToLower(msg), "uuid="+uuid) {
					clevis = true
				}
			}
		}
		unit := cryptsetupUnit(v.MappingName)
		startRecorded := v.MappingName != "" && began[unit] && done[unit]
		switch {
		case clevis:
			u.Methods[uuid] = pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_AUTOMATIC
		case fellBack && prompted:
			u.Methods[uuid] = pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_MANUAL
		case startRecorded && !prompted:
			// Opened by the TPM2 (or a key file): nobody was asked.
			u.Methods[uuid] = pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_AUTOMATIC
		}
	}
	return u
}

// cryptsetupUnit returns the unit that unlocks a mapping at boot,
// systemd-cryptsetup@NAME.service with the name escaped the way systemd
// does it.
func cryptsetupUnit(mapping string) string {
	var b strings.Builder
	for i := 0; i < len(mapping); i++ {
		c := mapping[i]
		switch {
		case c == '/':
			b.WriteByte('-')
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == ':', c == '_', c == '.' && i > 0:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	return "systemd-cryptsetup@" + b.String() + ".service"
}

// cmdlineNamesVolume reports whether a systemd-cryptsetup command line
// ("systemd-cryptsetup attach NAME DEVICE ...") is about the volume.
func cmdlineNamesVolume(cmdline string, v *Volume) bool {
	args := strings.Fields(cmdline)
	for i, a := range args {
		if a != "attach" || i+1 >= len(args) {
			continue
		}
		if v.MappingName != "" && args[i+1] == v.MappingName {
			return true
		}
		if i+2 < len(args) {
			dev := strings.ToLower(args[i+2])
			return strings.Contains(dev, strings.ToLower(v.LuksUUID)) || (v.DevicePath != "" && args[i+2] == v.DevicePath)
		}
	}
	return false
}

func parseJournal(out string) []journalEntry {
	var entries []journalEntry
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var e journalEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			entries = append(entries, e)
		}
	}
	return entries
}
