// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package models

import (
	"time"

	"github.com/VuteTech/Bor/server/pkg/cryptoinventory"
)

// Kinds of node facts: the sections of a facts report.
const (
	FactSystem         = "system"
	FactHardware       = "hardware"
	FactMac            = "mac"
	FactUpdates        = "updates"
	FactDiskEncryption = "disk_encryption"
	FactCrypto         = "crypto"
	FactNetwork        = "network"
)

// NodeFact is when a node last reported one kind of data.
type NodeFact struct {
	Kind       string    `json:"kind"`
	SHA256     string    `json:"sha256"`
	ReportedAt time.Time `json:"reported_at"`
}

// The cryptography inventory types are those of the public
// cryptoinventory package, which the fleet views are built on.

// CryptoAsset is one use of cryptography a node reported.
type CryptoAsset = cryptoinventory.Asset

// HardwareInfo is the make, model and firmware level of a node.
type HardwareInfo = cryptoinventory.Hardware

// CryptoInventoryData is the stored body of a crypto section.
type CryptoInventoryData = cryptoinventory.CryptoData

// DiskEncryptionFacts is the stored body of a disk_encryption section.
type DiskEncryptionFacts = cryptoinventory.DiskEncryptionFacts

// DiskEncryptionVol is one LUKS volume of DiskEncryptionFacts.
type DiskEncryptionVol = cryptoinventory.DiskEncryptionVol
