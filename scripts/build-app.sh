#!/usr/bin/env bash
# Builds LocalEncrypt.app and the `lenc` command line tool into ./build.
#
# Usage: scripts/build-app.sh [--universal] [--sign "Developer ID Application: …"]
#
#   --universal   build for Apple silicon and Intel (needs full Xcode)
#   --sign ID     sign with a Developer ID (default: ad-hoc signature, fine for your own Mac)
set -euo pipefail

cd "$(dirname "$0")/.."
VERSION="1.0.0"
BUILD_NUMBER="${BUILD_NUMBER:-$(git rev-list --count HEAD 2>/dev/null || echo 1)}"
UNIVERSAL=0
SIGN_ID="-"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --universal) UNIVERSAL=1; shift ;;
    --sign) SIGN_ID="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

ARCH_FLAGS=()
if [[ $UNIVERSAL == 1 ]]; then
  ARCH_FLAGS=(--arch arm64 --arch x86_64)
fi

echo "==> Building (release)"
swift build -c release ${ARCH_FLAGS[@]+"${ARCH_FLAGS[@]}"} --product LocalEncrypt
swift build -c release ${ARCH_FLAGS[@]+"${ARCH_FLAGS[@]}"} --product lenc
BIN_DIR="$(swift build -c release ${ARCH_FLAGS[@]+"${ARCH_FLAGS[@]}"} --show-bin-path)"

OUT="build"
APP="$OUT/LocalEncrypt.app"
rm -rf "$APP" "$OUT/LocalEncrypt.zip"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/bin"

cp "$BIN_DIR/LocalEncrypt" "$APP/Contents/MacOS/LocalEncrypt"
cp "$BIN_DIR/lenc" "$APP/Contents/Resources/bin/lenc"
cp "$BIN_DIR/lenc" "$OUT/lenc"
sed -e "s/__VERSION__/$VERSION/" -e "s/__BUILD__/$BUILD_NUMBER/" packaging/Info.plist > "$APP/Contents/Info.plist"
printf 'APPL????' > "$APP/Contents/PkgInfo"

echo "==> Generating icon"
ICONSET="$OUT/AppIcon.iconset"
rm -rf "$ICONSET"
if swift scripts/make-icon.swift "$ICONSET" && iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"; then
  echo "    icon OK"
else
  echo "    (icon generation skipped)"
fi
rm -rf "$ICONSET"

echo "==> Signing ($SIGN_ID)"
if [[ "$SIGN_ID" == "-" ]]; then
  codesign --force --sign - "$APP/Contents/Resources/bin/lenc"
  codesign --force --sign - "$APP"
  codesign --force --sign - "$OUT/lenc"
else
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$APP/Contents/Resources/bin/lenc"
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$APP"
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$OUT/lenc"
fi
codesign --verify --deep --strict "$APP"

(cd "$OUT" && ditto -c -k --keepParent LocalEncrypt.app LocalEncrypt.zip)
echo "==> Done"
echo "    App: $APP"
echo "    CLI: $OUT/lenc   (install: sudo cp $OUT/lenc /usr/local/bin/)"
