#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Vute Tech LTD
#
# Runs govulncheck on the Go modules of the repository and fails when a
# known vulnerability is reachable from the code, unless it is listed in
# .govulncheck-allow with a date that has not passed.
#
#   scripts/govulncheck.sh [module-dir ...]     default: server agent e2e
#
# govulncheck has no ignore file of its own, so this script reads its JSON
# output. Only vulnerabilities whose vulnerable function is called count:
# a vulnerable module that is merely required is not reported.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
allow_file="$root/.govulncheck-allow"
today="$(date -u +%Y-%m-%d)"

command -v govulncheck >/dev/null || {
	echo "govulncheck is not installed: go install golang.org/x/vuln/cmd/govulncheck@latest" >&2
	exit 2
}
command -v jq >/dev/null || { echo "jq is not installed" >&2; exit 2; }

# Build tags per module, so that tagged code is scanned as well.
tags_for() {
	case "$1" in
	server) echo "pkcs11" ;;
	e2e) echo "e2e" ;;
	*) echo "" ;;
	esac
}

# allowed ID prints the expiry date of an allow-list entry, if there is one.
allowed() {
	[ -f "$allow_file" ] || return 0
	awk -v id="$1" '$1 == id { print $2; exit }' "$allow_file"
}

modules=("$@")
[ ${#modules[@]} -gt 0 ] || modules=(server agent e2e)

failed=0
for module in "${modules[@]}"; do
	echo "== govulncheck: $module"
	out="$(mktemp)"
	# The pkcs11 tag needs CGO (a C compiler), as the tagged build does.
	if ! (cd "$root/$module" && govulncheck -format json -tags "$(tags_for "$module")" ./... >"$out"); then
		echo "govulncheck failed to run on $module" >&2
		rm -f "$out"
		exit 2
	fi
	# A finding whose first trace frame names a function is a call into
	# vulnerable code.
	ids="$(jq -r 'select(.finding != null) | select(.finding.trace[0].function != null) | .finding.osv' "$out" | sort -u)"
	for id in $ids; do
		summary="$(jq -r --arg id "$id" 'select(.osv != null and .osv.id == $id) | .osv.summary' "$out" | head -n 1)"
		fixed="$(jq -r --arg id "$id" 'select(.finding != null and .finding.osv == $id) | .finding.fixed_version // empty' "$out" | sort -u | head -n 1)"
		until="$(allowed "$id")"
		if [ -n "$until" ] && [[ ! "$today" > "$until" ]]; then
			echo "allowed until $until: $id $summary"
			continue
		fi
		[ -z "$until" ] || echo "the allow-list entry for $id expired on $until" >&2
		echo "VULNERABLE: $id $summary (fixed in: ${fixed:-no fix yet}) https://pkg.go.dev/vuln/$id" >&2
		failed=1
	done
	[ -n "$ids" ] || echo "no reachable vulnerabilities"
	rm -f "$out"
done

# An entry that outlived its date must be renewed or removed.
if [ -f "$allow_file" ]; then
	while read -r id until _; do
		case "$id" in '' | '#'*) continue ;; esac
		if [[ "$today" > "$until" ]]; then
			echo "expired allow-list entry: $id ($until)" >&2
			failed=1
		fi
	done <"$allow_file"
fi

exit "$failed"
