#!/usr/bin/env bash
set -euo pipefail

# Build a native macOS Fjord.app bundle with icon, Info.plist, and fjord:// URL scheme.
#
# Usage:
#   ./scripts/bundle-macos.sh                            # Release build -> dist/Fjord.app
#   ./scripts/bundle-macos.sh --debug                    # Debug build   -> dist/Fjord.app
#   ./scripts/bundle-macos.sh --perf                     # Release + perf telemetry -> dist/Fjord.app
#   ./scripts/bundle-macos.sh --dmg dist/Fjord.dmg       # Also create drag-to-Applications DMG
#   ./scripts/bundle-macos.sh --install                  # Release build + install to /Applications/Fjord.app
#   ./scripts/bundle-macos.sh --sign "Developer ID ..."  # Sign with macOS Hardened Runtime
#   ./scripts/bundle-macos.sh --sign "..." --notarize    # Sign + Apple notarytool + staple

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="release"
PERF_LOG=0
INSTALL=0
SIGN_IDENTITY=""
NOTARIZE=0
DMG_OUT=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --debug) PROFILE="debug"; shift ;;
        --release) PROFILE="release"; shift ;;
        --perf) PROFILE="release"; PERF_LOG=1; shift ;;
        --install) INSTALL=1; shift ;;
        --dmg)
            DMG_OUT="${2:-}"
            if [[ -z "$DMG_OUT" ]]; then
                echo "Missing output path after --dmg" >&2
                exit 2
            fi
            shift 2 ;;
        --sign)
            SIGN_IDENTITY="${2:-}"
            if [[ -z "$SIGN_IDENTITY" ]]; then
                echo "Missing signing identity after --sign" >&2
                exit 2
            fi
            shift 2 ;;
        --notarize) NOTARIZE=1; shift ;;
        -h|--help)
            sed -n '3,11p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

VERSION="$(awk -F'"' '/^version *= *"/ { print $2; exit }' "$ROOT_DIR/Cargo.toml")"
VERSION="${VERSION:-0.1.0}"

FEATURE_LIST=()
if [[ "$PERF_LOG" -eq 1 ]]; then
    FEATURE_LIST+=("fjord-app/perf-log")
fi
if ! xcrun -sdk macosx metal -v >/dev/null 2>&1; then
    echo "==> Metal Toolchain CLI not available; enabling fjord-app/runtime-shaders"
    FEATURE_LIST+=("fjord-app/runtime-shaders")
fi
CARGO_FEATURES=()
if [[ "${#FEATURE_LIST[@]}" -gt 0 ]]; then
    CARGO_FEATURES=(--features "${FEATURE_LIST[*]}")
fi

echo "==> Building fjord-app ($PROFILE, perf=$PERF_LOG, v$VERSION)..."
if [[ "$PROFILE" == "release" ]]; then
    cargo build --locked --release -p fjord-app ${CARGO_FEATURES[@]+"${CARGO_FEATURES[@]}"} --manifest-path "$ROOT_DIR/Cargo.toml"
    BIN_PATH="$ROOT_DIR/target/release/fjord-app"
else
    cargo build --locked -p fjord-app ${CARGO_FEATURES[@]+"${CARGO_FEATURES[@]}"} --manifest-path "$ROOT_DIR/Cargo.toml"
    BIN_PATH="$ROOT_DIR/target/debug/fjord-app"
fi

DIST_DIR="$ROOT_DIR/dist"
APP_DIR="$DIST_DIR/Fjord.app"
CONTENTS_DIR="$APP_DIR/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RESOURCES_DIR="$CONTENTS_DIR/Resources"

rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"
cp "$BIN_PATH" "$MACOS_DIR/fjord-app"
chmod +x "$MACOS_DIR/fjord-app"

# Generate Fjord.icns from the checked-in 1024x1024 master PNG using macOS sips + iconutil.
BASE_PNG="$ROOT_DIR/assets/icon.png"
if [[ ! -f "$BASE_PNG" ]]; then
    echo "Missing app icon asset: $BASE_PNG" >&2
    exit 1
fi

TMP_ICON_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_ICON_DIR"' EXIT

ICONSET="$TMP_ICON_DIR/Fjord.iconset"
mkdir -p "$ICONSET"
for sz in 16 32 128 256 512; do
    sips -z "$sz" "$sz" "$BASE_PNG" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    sips -z "$sz2" "$sz2" "$BASE_PNG" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$RESOURCES_DIR/Fjord.icns"

cat > "$CONTENTS_DIR/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>Fjord</string>
    <key>CFBundleExecutable</key>
    <string>fjord-app</string>
    <key>CFBundleIconFile</key>
    <string>Fjord</string>
    <key>CFBundleIdentifier</key>
    <string>io.github.alexvikman.fjord</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Fjord</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.developer-tools</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSSupportsAutomaticGraphicsSwitching</key>
    <true/>
    <key>CFBundleURLTypes</key>
    <array>
        <dict>
            <key>CFBundleURLName</key>
            <string>Fjord Terminal URL</string>
            <key>CFBundleURLSchemes</key>
            <array>
                <string>fjord</string>
            </array>
        </dict>
    </array>
</dict>
</plist>
PLIST

if [[ -n "${FJORD_NIGHTLY_COMMIT:-}" ]]; then
    NIGHTLY_SHORT="$(printf '%s' "$FJORD_NIGHTLY_COMMIT" | tr '[:upper:]' '[:lower:]' | cut -c1-7)"
    if [[ "$NIGHTLY_SHORT" =~ ^[0-9a-f]{7}$ ]]; then
        /usr/libexec/PlistBuddy -c "Add :FjordNightlyCommit string ${NIGHTLY_SHORT}" "$CONTENTS_DIR/Info.plist"
    fi
fi

plutil -lint "$CONTENTS_DIR/Info.plist"

ENTITLEMENTS="$ROOT_DIR/assets/entitlements.plist"
plutil -lint "$ENTITLEMENTS"
xattr -cr "$APP_DIR"

if [[ -n "$SIGN_IDENTITY" ]]; then
    echo "==> Code-signing Fjord.app with Hardened Runtime ($SIGN_IDENTITY)..."
    codesign --force --deep --options runtime --timestamp \
        --entitlements "$ENTITLEMENTS" \
        --sign "$SIGN_IDENTITY" \
        "$APP_DIR"
    codesign --verify --deep --strict --verbose=2 "$APP_DIR"

    if [[ "$NOTARIZE" -eq 1 ]]; then
        echo "==> Submitting Fjord.app for Apple notarization..."
        NOTARY_ZIP="$TMP_ICON_DIR/Fjord-notarize.zip"
        ditto -c -k --keepParent "$APP_DIR" "$NOTARY_ZIP"
        xcrun notarytool submit "$NOTARY_ZIP" \
            --apple-id "${APPLE_ID:?Set APPLE_ID for notarization}" \
            --team-id "${APPLE_TEAM_ID:?Set APPLE_TEAM_ID for notarization}" \
            --password "${APPLE_APP_SPECIFIC_PASSWORD:?Set APPLE_APP_SPECIFIC_PASSWORD for notarization}" \
            --wait
        xcrun stapler staple "$APP_DIR"
        spctl --assess --type exec --verbose=2 "$APP_DIR"
    fi
else
    echo "==> Ad-hoc code-signing Fjord.app with Hardened Runtime..."
    codesign --force --deep --options runtime \
        --entitlements "$ENTITLEMENTS" \
        --sign - \
        "$APP_DIR"
    codesign --verify --deep --strict --verbose=2 "$APP_DIR"
fi

echo "==> Built macOS bundle: $APP_DIR"

if [[ -n "$DMG_OUT" ]]; then
    echo "==> Creating macOS installer DMG: $DMG_OUT..."
    mkdir -p "$(dirname "$DMG_OUT")"
    DMG_STAGE="$TMP_ICON_DIR/dmg-stage"
    rm -rf "$DMG_STAGE"
    mkdir -p "$DMG_STAGE"
    ditto "$APP_DIR" "$DMG_STAGE/Fjord.app"
    ln -s /Applications "$DMG_STAGE/Applications"

    attempt=1
    while true; do
        if hdiutil create -volname "Fjord" -srcfolder "$DMG_STAGE" -fs HFS+ -format UDZO -ov "$DMG_OUT"; then
            break
        fi
        if [[ "$attempt" -ge 5 ]]; then
            echo "bundle-macos: hdiutil create failed after $attempt attempts" >&2
            exit 1
        fi
        echo "bundle-macos: hdiutil create failed (attempt $attempt), retrying..." >&2
        rm -f "$DMG_OUT"
        attempt=$((attempt + 1))
        sleep 5
    done
    if [[ -n "$SIGN_IDENTITY" ]]; then
        codesign --force --timestamp --sign "$SIGN_IDENTITY" "$DMG_OUT"
    fi
    echo "==> Built macOS installer DMG: $DMG_OUT"
fi

if [[ "$INSTALL" -eq 1 ]]; then
    echo "==> Installing to /Applications/Fjord.app..."
    rm -rf /Applications/Fjord.app
    cp -R "$APP_DIR" /Applications/Fjord.app
    /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f /Applications/Fjord.app || true
    mkdir -p "$HOME/.local/bin"
    ln -sf /Applications/Fjord.app/Contents/MacOS/fjord-app "$HOME/.local/bin/fjord"
    echo "==> Installed /Applications/Fjord.app and CLI symlink ~/.local/bin/fjord"
    echo "    Ensure ~/.local/bin is in your PATH, then test: fjord --help"
fi
