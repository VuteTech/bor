// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package product holds the identity of Bor.
package product

import "dev.vute.tech/Bor/platform/brand"

// Brand names what Bor creates. The ID never changes, see brand.Brand.
var Brand = brand.MustNew("bor", "Bor")
