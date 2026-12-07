// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinv

import (
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Hardware reads the machine's make, model and firmware level from DMI,
// and the TPM version.
func (c *Collector) Hardware() *pb.HardwareInfo {
	read := func(p string) string {
		data, err := c.readFile(p)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(data))
	}
	const dmi = "/sys/class/dmi/id/"
	return &pb.HardwareInfo{
		SysVendor:      read(dmi + "sys_vendor"),
		ProductName:    read(dmi + "product_name"),
		ProductVersion: read(dmi + "product_version"),
		BiosVendor:     read(dmi + "bios_vendor"),
		BiosVersion:    read(dmi + "bios_version"),
		BiosDate:       read(dmi + "bios_date"),
		TpmVersion:     read("/sys/class/tpm/tpm0/tpm_version_major"),
	}
}
