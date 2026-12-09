#!/bin/sh
# Runs the tests that need a PKCS#11 token (the key-encryption key on an
# HSM) against a throwaway SoftHSM token. Needs softhsm2-util and a C
# compiler; nothing outside a temporary directory is touched.
set -eu

command -v softhsm2-util >/dev/null 2>&1 || {
	echo "softhsm2-util not found: install SoftHSM (softhsm2 / softhsm)" >&2
	exit 1
}

lib=${BOR_TEST_PKCS11_LIB:-}
if [ -z "$lib" ]; then
	for candidate in \
		/usr/lib/softhsm/libsofthsm2.so \
		/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so \
		/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so \
		/usr/lib64/pkcs11/libsofthsm2.so \
		/usr/lib64/softhsm/libsofthsm2.so; do
		if [ -f "$candidate" ]; then
			lib=$candidate
			break
		fi
	done
fi
[ -n "$lib" ] || {
	echo "libsofthsm2.so not found: set BOR_TEST_PKCS11_LIB" >&2
	exit 1
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/tokens"
printf 'directories.tokendir = %s\nobjectstore.backend = file\n' "$work/tokens" >"$work/softhsm2.conf"
export SOFTHSM2_CONF="$work/softhsm2.conf"
softhsm2-util --init-token --free --label bor-test --pin 123456 --so-pin 12345678 >/dev/null

export BOR_TEST_PKCS11_LIB="$lib" BOR_TEST_PKCS11_TOKEN_LABEL=bor-test BOR_TEST_PKCS11_PIN=123456
cd "$(dirname "$0")/../server"
CGO_ENABLED=1 go test -tags pkcs11 -count=1 ./internal/escrow/... ./internal/pki/... "$@"
