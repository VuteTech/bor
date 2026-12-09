// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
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
// plugins failed to open the volume, and then asks for a passphrase. The
// prompt is answered by Clevis, which logs the unlock, or by a person
// through a password agent.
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

	fields := "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_CMDLINE,UNIT,JOB_TYPE"
	crypt, err := runCommand(ctx, &runRequest{
		Name:    "journalctl",
		Args:    []string{"-b", "-o", "json", "--no-pager", fields, "-t", "systemd-cryptsetup", "-t", "clevis-luks-askpass"},
		Timeout: 30 * time.Second,
	})
	if err != nil {
		return u
	}
	agentArgs := []string{"-b", "-o", "json", "--no-pager", fields}
	for i, unit := range passwordAgentUnits {
		if i > 0 {
			agentArgs = append(agentArgs, "+")
		}
		agentArgs = append(agentArgs, "_PID=1", "UNIT="+unit)
	}
	agents, err := runCommand(ctx, &runRequest{Name: "journalctl", Args: agentArgs, Timeout: 30 * time.Second})
	if err != nil {
		return u
	}

	prompted := false
	for _, e := range parseJournal(agents.Stdout) {
		if e.JobType == "start" {
			prompted = true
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
		switch {
		case clevis:
			u.Methods[uuid] = pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_AUTOMATIC
		case fellBack && prompted:
			u.Methods[uuid] = pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_MANUAL
		}
	}
	return u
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
