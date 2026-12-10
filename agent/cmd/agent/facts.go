// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package main

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/VuteTech/Bor/agent/internal/cryptoinv"
	"github.com/VuteTech/Bor/agent/internal/policyclient"
	"github.com/VuteTech/Bor/agent/internal/sysinfo"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// factCollector collects one kind of node facts on its own interval; with
// no interval it is sent with every heartbeat instead.
// Kinds tied to a policy (mac, updates, disk_encryption) are collected by
// their policy code and sent through the same client call.
type factCollector struct {
	kind     string
	interval time.Duration
	timeout  time.Duration
	collect  func(ctx context.Context) *pb.NodeFactSection
}

// systemFacts is sent with every heartbeat.
var systemFacts = factCollector{policyclient.FactSystem, 0, 30 * time.Second, collectSystemFacts}

var factCollectors = []factCollector{
	systemFacts,
	{policyclient.FactHardware, time.Hour, 30 * time.Second, func(context.Context) *pb.NodeFactSection {
		return &pb.NodeFactSection{Body: &pb.NodeFactSection_Hardware{Hardware: cryptoinv.New().Hardware()}}
	}},
	{policyclient.FactCrypto, time.Hour, 2 * time.Minute, func(ctx context.Context) *pb.NodeFactSection {
		return &pb.NodeFactSection{Body: &pb.NodeFactSection_Crypto{Crypto: cryptoinv.New().Collect(ctx)}}
	}},
	{policyclient.FactNetwork, time.Hour, 30 * time.Second, func(context.Context) *pb.NodeFactSection {
		return collectNetworkFacts(networkFactsConfig())
	}},
	{policyclient.FactRemoteShell, time.Hour, 5 * time.Second, func(context.Context) *pb.NodeFactSection {
		return &pb.NodeFactSection{Body: &pb.NodeFactSection_RemoteShell{RemoteShell: remoteShellCapability()}}
	}},
	{policyclient.FactRemoteDesktop, time.Hour, 5 * time.Second, func(context.Context) *pb.NodeFactSection {
		return &pb.NodeFactSection{Body: &pb.NodeFactSection_RemoteDesktop{RemoteDesktop: remoteDesktopCapability()}}
	}},
}

var (
	factsMu     sync.Mutex
	factsCancel context.CancelFunc
)

// collectSystemFacts reads the node's identity, OS, desktops and MAC
// state.
func collectSystemFacts(context.Context) *pb.NodeFactSection {
	si := sysinfo.Collect()
	desktopEnvs := make([]string, 0, len(si.DesktopEnvs))
	for _, de := range si.DesktopEnvs {
		desktopEnvs = append(desktopEnvs, de.String())
	}
	lsm, lsmMode := macLSM()
	return &pb.NodeFactSection{Body: &pb.NodeFactSection_System{System: &pb.SystemFacts{
		Fqdn: si.FQDN, IpAddress: si.IPAddress, OsName: si.OS.Name, OsVersion: si.OS.Version,
		DesktopEnvs: desktopEnvs, AgentVersion: Version, MachineId: si.MachineID,
		Lsm: lsm, LsmMode: lsmMode,
	}}}
}

// reportFacts collects the given collectors and sends them in one call;
// force sends every body even when unchanged.
func reportFacts(ctx context.Context, client *policyclient.Client, force bool, collectors ...factCollector) {
	sections := make([]*pb.NodeFactSection, 0, len(collectors))
	for _, c := range collectors {
		cctx, cancel := context.WithTimeout(ctx, c.timeout)
		sections = append(sections, c.collect(cctx))
		cancel()
	}
	if err := client.ReportFacts(ctx, force, sections...); err != nil {
		log.Printf("node facts: report failed (non-fatal): %v", err)
	}
}

// reportAllFacts sends every collector's facts now.
func reportAllFacts(ctx context.Context, client *policyclient.Client, force bool) {
	reportFacts(ctx, client, force, factCollectors...)
}

// startFactsTicker reports every kind for the new stream and, the first
// time, starts each collector's interval. On a later stream unchanged
// kinds go without their body, and the server asks for any it lost.
func startFactsTicker(ctx context.Context, client *policyclient.Client) {
	go reportAllFacts(ctx, client, false)
	factsMu.Lock()
	defer factsMu.Unlock()
	if factsCancel != nil {
		return
	}
	tickCtx, cancel := context.WithCancel(ctx)
	factsCancel = cancel
	for _, c := range factCollectors {
		if c.interval <= 0 {
			continue
		}
		go func(c factCollector) {
			ticker := time.NewTicker(c.interval)
			defer ticker.Stop()
			for {
				select {
				case <-tickCtx.Done():
					return
				case <-ticker.C:
					reportFacts(tickCtx, client, false, c)
				}
			}
		}(c)
	}
}

func stopFactsTicker() {
	factsMu.Lock()
	defer factsMu.Unlock()
	if factsCancel != nil {
		factsCancel()
		factsCancel = nil
	}
}
