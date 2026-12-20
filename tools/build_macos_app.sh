#!/usr/bin/env bash
# Builds "Rusty ASN.1.app", a macOS application bundle, from the rusty-asn1 binary.
#
# Usage: tools/build_macos_app.sh [--universal] [--out DIR]
#
#   --universal  Build for both Apple silicon and Intel and merge them with lipo.
#                Needs: rustup target add aarch64-apple-darwin x86_64-apple-darwin
#   --out DIR    Where to put the bundle. Default: target/bundle/macos
#
# Environment:
#   BUNDLE_ID      CFBundleIdentifier. Default: dev.rustyasn1.RustyASN1
#   SIGN_IDENTITY  codesign identity. Default: "-" (ad-hoc, for running on this Mac).
#                  Use a "Developer ID Application: …" identity to distribute; notarise separately.
#
# Fonts, icons and data files are compiled into the binary, so the bundle only needs the binary,
# the icon and Info.plist.

set -euo pipefail

APP_NAME="Rusty ASN.1"
BIN_NAME="rusty-asn1"
BUNDLE_ID="${BUNDLE_ID:-dev.rustyasn1.RustyASN1}"
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
MIN_MACOS="11.0"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$ROOT/target/bundle/macos"
UNIVERSAL=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --universal) UNIVERSAL=1; shift ;;
        --out) OUT_DIR="$(mkdir -p "$2" && cd "$2" && pwd)"; shift 2 ;;
        -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unknown option: $1 (see --help)" >&2; exit 2 ;;
    esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "This script builds a macOS .app and must run on macOS." >&2
    exit 1
fi

for tool in cargo codesign plutil lipo; do
    command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 1; }
done

ICON="$ROOT/assets/brand/generated/AppIcon.icns"
[[ -f "$ICON" ]] || { echo "Missing $ICON (run tools/gen_assets.py)." >&2; exit 1; }

VERSION="$(sed -n 's/^version *= *"\([^"]*\)".*/\1/p' "$ROOT/app/Cargo.toml" | head -n 1)"
[[ -n "$VERSION" ]] || { echo "Could not read the version from app/Cargo.toml." >&2; exit 1; }

# Match the deployment target to LSMinimumSystemVersion below.
export MACOSX_DEPLOYMENT_TARGET="$MIN_MACOS"

cd "$ROOT"
if [[ "$UNIVERSAL" == 1 ]]; then
    TARGETS=(aarch64-apple-darwin x86_64-apple-darwin)
    installed="$(rustup target list --installed)"
    for t in "${TARGETS[@]}"; do
        grep -qx "$t" <<<"$installed" || {
            echo "Rust target $t is not installed. Run: rustup target add $t" >&2
            exit 1
        }
    done
    BINS=()
    for t in "${TARGETS[@]}"; do
        echo "==> cargo build --release --target $t"
        cargo build --release -p rusty-asn1 --target "$t"
        BINS+=("$ROOT/target/$t/release/$BIN_NAME")
    done
    BUILT="$ROOT/target/universal-apple-darwin/release/$BIN_NAME"
    mkdir -p "$(dirname "$BUILT")"
    lipo -create -output "$BUILT" "${BINS[@]}"
else
    echo "==> cargo build --release"
    cargo build --release -p rusty-asn1
    BUILT="$ROOT/target/release/$BIN_NAME"
fi

APP="$OUT_DIR/$APP_NAME.app"
echo "==> assembling $APP"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BUILT" "$APP/Contents/MacOS/$BIN_NAME"
cp "$ICON" "$APP/Contents/Resources/AppIcon.icns"
printf 'APPL????' > "$APP/Contents/PkgInfo"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>$APP_NAME</string>
    <key>CFBundleExecutable</key>
    <string>$BIN_NAME</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>$BUNDLE_ID</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>$APP_NAME</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>$VERSION</string>
    <key>CFBundleVersion</key>
    <string>$VERSION</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.developer-tools</string>
    <key>LSMinimumSystemVersion</key>
    <string>$MIN_MACOS</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSHumanReadableCopyright</key>
    <string>MIT licence</string>
    <key>NSSupportsAutomaticGraphicsSwitching</key>
    <true/>
</dict>
</plist>
PLIST
plutil -lint -s "$APP/Contents/Info.plist"

echo "==> codesign (identity: $SIGN_IDENTITY)"
# Notarisation needs a secure timestamp; an ad-hoc signature can't have one.
if [[ "$SIGN_IDENTITY" == "-" ]]; then TIMESTAMP=--timestamp=none; else TIMESTAMP=--timestamp; fi
codesign --force "$TIMESTAMP" --options runtime --sign "$SIGN_IDENTITY" "$APP"
codesign --verify --strict "$APP"

echo "==> done: $APP ($(lipo -archs "$APP/Contents/MacOS/$BIN_NAME"), version $VERSION)"
