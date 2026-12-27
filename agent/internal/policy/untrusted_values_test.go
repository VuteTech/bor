// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"strings"
	"testing"

	"github.com/VuteTech/Bor/agent/internal/updates"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// A hold is written into a quoted string of an apt file and a line of a dnf
// file, and passed to zypper: one that could end the string or the line,
// or that reads as an option, is left out.
func TestMergeUpdatesPolicies_LeavesOutUnsafeHolds(t *testing.T) {
	d := MergeUpdatesPolicies([]UpdatesEntry{{ID: "p", Name: "p", Priority: 1, Policy: &pb.UpdatesPolicy{
		Mode: pb.UpdatesMode_UPDATES_MODE_ALL,
		Hold: []string{
			"linux-image-*",
			"firefox",
			`x";};DPkg::Pre-Invoke {"id";};//`,
			"kernel\nexclude=",
			"--root=/tmp/x",
			"",
		},
	}}})
	holds := d.SortedHolds()
	if strings.Join(holds, ",") != "firefox,linux-image-*" {
		t.Fatalf("holds = %q, want the two package patterns", holds)
	}
	conf := string(updates.RenderAptConf(updates.ModeAll, "debian", holds, false))
	if strings.Contains(conf, "Pre-Invoke") {
		t.Errorf("the apt configuration carries an injected option:\n%s", conf)
	}
}

func TestMergeUpdatesPolicies_LeavesOutAnUnsafeSchedule(t *testing.T) {
	merge := func(s *pb.UpdatesSchedule) *pb.UpdatesSchedule {
		return MergeUpdatesPolicies([]UpdatesEntry{{ID: "p", Name: "p", Priority: 1, Policy: &pb.UpdatesPolicy{
			Mode: pb.UpdatesMode_UPDATES_MODE_ALL, Schedule: s,
		}}}).Schedule
	}
	if got := merge(&pb.UpdatesSchedule{OnCalendar: "Sat *-*-* 03:00:00", RandomizedDelay: "30min"}); got == nil {
		t.Error("a valid schedule was left out")
	}
	for name, s := range map[string]*pb.UpdatesSchedule{
		"calendar with a second line": {OnCalendar: "daily\n[Service]\nExecStartPre=/bin/x"},
		"delay with a second line":    {OnCalendar: "daily", RandomizedDelay: "1h\nOnBootSec=1"},
	} {
		if got := merge(s); got != nil {
			t.Errorf("%s: the schedule was kept: %v", name, got)
		}
	}
}

// The typed settings of a drop-in become lines of a unit file.
func TestMergeSystemdPolicies_LeavesOutSettingsWithLineBreaks(t *testing.T) {
	unit := func(name string, dropIn *pb.SystemdDropIn) *pb.SystemdUnit {
		return &pb.SystemdUnit{Name: name, DropIn: dropIn}
	}
	d := MergeSystemdPolicies([]SystemdEntry{{ID: "p", Name: "p", Priority: 1, Policy: &pb.SystemdPolicy{Units: []*pb.SystemdUnit{
		unit("good.service", &pb.SystemdDropIn{Service: &pb.SystemdServiceSettings{Restart: "on-failure", Environment: []string{"A=b c"}}}),
		unit("restart.service", &pb.SystemdDropIn{Service: &pb.SystemdServiceSettings{Restart: "no\nExecStartPre=/bin/x"}}),
		unit("env.service", &pb.SystemdDropIn{Service: &pb.SystemdServiceSettings{Environment: []string{"A=b\nExecStartPre=/bin/x"}}}),
		unit("good.timer", &pb.SystemdDropIn{Timer: &pb.SystemdTimerSettings{OnCalendar: []string{"daily"}}}),
		unit("bad.timer", &pb.SystemdDropIn{Timer: &pb.SystemdTimerSettings{OnBootSec: "5min\n[Service]\nExecStart=/bin/x"}}),
	}}}})
	rendered := map[string]string{}
	for key, u := range d.Units {
		rendered[key] = string(RenderSystemdDropIn(u))
	}
	for key, text := range rendered {
		if strings.Contains(text, "/bin/x") {
			t.Errorf("%s: the drop-in carries an injected directive:\n%s", key, text)
		}
	}
	if !strings.Contains(rendered["good.service"], "Restart=on-failure") || !strings.Contains(rendered["good.timer"], "OnCalendar=daily") {
		t.Errorf("valid settings were left out: %q", rendered)
	}
}
