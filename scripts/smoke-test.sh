#!/usr/bin/env bash
# End-to-end test of the `lenc` command line tool in an isolated temporary folder.
# Uses a file-based key store and config dir, so it never touches your Keychain or settings.
#
# Usage: scripts/smoke-test.sh path/to/lenc
set -euo pipefail

LENC="$(cd "$(dirname "${1:?usage: smoke-test.sh path/to/lenc}")" && pwd)/$(basename "$1")"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export LOCALENCRYPT_CONFIG_DIR="$WORK/config"
export LOCALENCRYPT_KEYSTORE="$WORK/config/identities.json"
export NO_COLOR=1
cd "$WORK"

pass() { printf '  ✔ %s\n' "$1"; }
fail() { printf '  ✖ %s\n' "$1"; exit 1; }
expect_fail() { # expect_fail <expected exit code> <description> <command...>
  local code=$1 what=$2; shift 2
  set +e; "$@" >/dev/null 2>&1; local rc=$?; set -e
  [[ $rc == "$code" ]] || fail "$what (exit $rc, expected $code)"
  pass "$what"
}

echo "lenc smoke test ($("$LENC" --version))"

"$LENC" >/dev/null && pass "first run shows the introduction" || fail "first run shows the introduction"
"$LENC" | grep "Everyday commands" >/dev/null && pass "second run shows the overview" || fail "second run shows the overview"
"$LENC" help >/dev/null && pass "help" || fail "help"
"$LENC" help encrypt | grep "EXAMPLES" >/dev/null && pass "command help has examples" || fail "command help has examples"
"$LENC" guide security | grep "scrypt" >/dev/null && pass "guide" || fail "guide"
"$LENC" demo --fast >/dev/null && pass "demo" || fail "demo"

printf 'correct horse battery staple\n' > pw.txt
printf 'hello, world\n' > hello.txt
mkdir -p folder/sub && printf 'a' > folder/a.txt && printf 'b' > folder/sub/b.txt && ln -s a.txt folder/link

"$LENC" encrypt hello.txt --password-file pw.txt --strength fast -q && [[ -f hello.txt.lenc ]] && pass "encrypt file" || fail "encrypt file"
"$LENC" info hello.txt.lenc | grep "Password" >/dev/null && pass "info shows the password slot" || fail "info shows the password slot"
"$LENC" verify hello.txt.lenc --password-file pw.txt >/dev/null 2>&1 && pass "verify" || fail "verify"
expect_fail 1 "refuses to overwrite an existing file" "$LENC" decrypt hello.txt.lenc --password-file pw.txt
"$LENC" decrypt hello.txt.lenc --password-file pw.txt --output-dir out -q && cmp hello.txt out/hello.txt && pass "decrypt file" || fail "decrypt file"
[[ "$("$LENC" decrypt hello.txt.lenc --password-file pw.txt -o -)" == "hello, world" ]] && pass "decrypt to stdout" || fail "decrypt to stdout"

printf 'wrong password!!\n' > bad.txt
expect_fail 3 "wrong password exits with 3" "$LENC" decrypt hello.txt.lenc --password-file bad.txt --no-prompt --output-dir out2
[[ ! -e out2/hello.txt ]] && pass "nothing written on wrong password" || fail "nothing written on wrong password"

cp hello.txt.lenc tampered.lenc
printf '\x00' | dd of=tampered.lenc bs=1 seek=$(( $(wc -c < tampered.lenc) - 5 )) conv=notrunc 2>/dev/null
expect_fail 4 "tampered file exits with 4" "$LENC" verify tampered.lenc --password-file pw.txt --no-prompt

"$LENC" encrypt folder --password-file pw.txt --strength fast -q && pass "encrypt folder" || fail "encrypt folder"
"$LENC" decrypt folder.lenc --password-file pw.txt --output-dir restored -q && diff -r folder restored/folder && pass "folder round trip (incl. symlink)" || fail "folder round trip (incl. symlink)"

"$LENC" keys generate --name "Smoke" >/dev/null 2>&1 && pass "generate key" || fail "generate key"
PUB="$("$LENC" keys show Smoke)"
[[ "$PUB" == lenc-pub-* ]] && pass "show public key" || fail "show public key"
"$LENC" contacts add friend "$PUB" >/dev/null 2>&1 && pass "add contact" || fail "add contact"
"$LENC" encrypt hello.txt -r friend -o hello-pk.lenc -q && pass "encrypt to a contact" || fail "encrypt to a contact"
"$LENC" decrypt hello-pk.lenc --output-dir pk -q --no-prompt && cmp hello.txt pk/hello.txt && pass "decrypt with stored key (no password)" || fail "decrypt with stored key (no password)"
"$LENC" keys export Smoke --secret -o backup.txt >/dev/null 2>&1 && pass "export secret key" || fail "export secret key"
expect_fail 3 "key-only file needs the key" "$LENC" decrypt hello-pk.lenc --no-keychain --no-prompt --output-dir nk
"$LENC" decrypt hello-pk.lenc --no-keychain -i backup.txt --output-dir ik -q && cmp hello.txt ik/hello.txt && pass "decrypt with exported identity file" || fail "decrypt with exported identity file"

ARMOR="$(printf 'top secret' | "$LENC" text encrypt -r friend)"
[[ "$ARMOR" == *"BEGIN LOCALENCRYPT MESSAGE"* ]] && pass "text encrypt" || fail "text encrypt"
[[ "$(printf '%s' "$ARMOR" | "$LENC" text decrypt --no-prompt)" == "top secret" ]] && pass "text decrypt" || fail "text decrypt"

"$LENC" encrypt hello.txt --password-file pw.txt --recovery-key --strength fast -o rec.lenc -q 2> rec.err
KEY="$(grep -Eo '[A-Z2-9]{5}(-[A-Z2-9]{5}){5}' rec.err | head -1)"
[[ -n "$KEY" ]] && pass "recovery key printed" || fail "recovery key printed"
printf '%s\n' "$KEY" > key.txt
"$LENC" verify rec.lenc --password-file key.txt >/dev/null 2>&1 && pass "recovery key unlocks the file" || fail "recovery key unlocks the file"

"$LENC" keyfile kf.bin >/dev/null 2>&1 && "$LENC" encrypt hello.txt --keyfile kf.bin -o kf.lenc -q && pass "encrypt with key file" || fail "encrypt with key file"
"$LENC" verify kf.lenc --keyfile kf.bin --no-prompt >/dev/null 2>&1 && pass "key file unlocks" || fail "key file unlocks"

"$LENC" rekey hello-pk.lenc --add-keyfile kf.bin >/dev/null 2>&1 && "$LENC" info hello-pk.lenc | grep "#2" >/dev/null && pass "rekey adds a slot" || fail "rekey adds a slot"
"$LENC" verify hello-pk.lenc --keyfile kf.bin --no-keychain --no-prompt >/dev/null 2>&1 && pass "new slot works" || fail "new slot works"

head -c 3000000 /dev/urandom > big.bin
"$LENC" encrypt big.bin --password-file pw.txt --strength fast --shred -q && [[ ! -e big.bin ]] && [[ -f big.bin.lenc ]] && pass "encrypt --shred removes the original after verifying" || fail "encrypt --shred removes the original after verifying"

printf 'data' | "$LENC" encrypt - --password-file pw.txt --strength fast -o stdin.lenc -q && pass "encrypt stdin" || fail "encrypt stdin"
[[ "$("$LENC" decrypt stdin.lenc --password-file pw.txt -o -)" == "data" ]] && pass "decrypt stdin-encrypted file" || fail "decrypt stdin-encrypted file"

"$LENC" password generate --length 32 | grep -E '^.{32}$' >/dev/null && pass "password generator" || fail "password generator"
"$LENC" config set strength strong >/dev/null 2>&1 && "$LENC" config show | grep "strong" >/dev/null && pass "config" || fail "config"
"$LENC" config set app-lock-minutes 5 >/dev/null 2>&1 && "$LENC" config show | grep -E "app-lock-minutes +5" >/dev/null && pass "config app-lock-minutes" || fail "config app-lock-minutes"
! "$LENC" config set app-lock-minutes forever >/dev/null 2>&1 && pass "config rejects invalid values" || fail "config rejects invalid values"
"$LENC" log | grep "Encrypted" >/dev/null && pass "activity log" || fail "activity log"

# Recovery keys work however they are typed.
RK="$("$LENC" password generate --recovery)"
printf 'recover me' > rk.txt
printf '%s\n' "$RK" > rk-pass.txt
"$LENC" encrypt rk.txt --password-file rk-pass.txt --strength fast --allow-weak -q \
  && printf '%s\n' "$(echo "$RK" | tr 'A-Z' 'a-z' | tr -d '-')" > rk-typed.txt \
  && [[ "$("$LENC" decrypt rk.txt.lenc --password-file rk-typed.txt --no-keychain --no-prompt -o -)" == "recover me" ]] \
  && pass "recovery key typed loosely" || fail "recovery key typed loosely"

if [[ "$(uname)" == "Darwin" ]]; then
  "$LENC" lock >/dev/null 2>&1 && pass "lock everything (nothing to lock)" || fail "lock everything (nothing to lock)"
fi

echo "All smoke tests passed."
