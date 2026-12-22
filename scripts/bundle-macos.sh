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

# Generate a clean 1024x1024 macOS app icon (dark obsidian squircle with Fjord chevron + amber cursor)
# using Python's standard library + macOS sips/iconutil (zero external dependencies).
TMP_ICON_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_ICON_DIR"' EXIT

BASE_PNG="$TMP_ICON_DIR/icon_1024.png"
python3 - "$BASE_PNG" <<'PY'
import math, struct, sys, zlib

out_path = sys.argv[1]
size = 1024
buf = bytearray(size * size * 4)

def clamp(v, lo=0.0, hi=1.0):
    return lo if v < lo else (hi if v > hi else v)

def smoothstep(e0, e1, x):
    t = clamp((x - e0) / (e1 - e0))
    return t * t * (3.0 - 2.0 * t)

def dist_seg(px, py, ax, ay, bx, by):
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    denom = vx * vx + vy * vy
    t = clamp((wx * vx + wy * vy) / denom) if denom > 0 else 0.0
    dx, dy = px - (ax + t * vx), py - (ay + t * vy)
    return math.hypot(dx, dy)

# macOS squircle padding (~10% margin on 1024 canvas)
pad = 100.0
half = size / 2.0
r_box = half - pad
corner = 185.0

for y in range(size):
    dy = abs(y + 0.5 - half)
    row_off = y * size * 4
    for x in range(size):
        dx = abs(x + 0.5 - half)
        # Signed distance to rounded square (continuous-like smooth bevel)
        qx = max(dx - (r_box - corner), 0.0)
        qy = max(dy - (r_box - corner), 0.0)
        sd = math.hypot(qx, qy) - corner
        if sd > 1.5:
            continue
        alpha = clamp(0.5 - sd / 1.5)

        # Deep obsidian-slate vertical gradient background
        ty = (y - pad) / (size - 2.0 * pad)
        br = 11.0 + 10.0 * (1.0 - clamp(ty))
        bg = 15.0 + 14.0 * (1.0 - clamp(ty))
        bb = 22.0 + 20.0 * (1.0 - clamp(ty))

        # Subtle cool fjord glow in upper-left
        gx = (x - 320.0) / 460.0
        gy = (y - 290.0) / 460.0
        glow = max(0.0, 1.0 - math.hypot(gx, gy)) ** 2.2
        br += 10.0 * glow
        bg += 42.0 * glow
        bb += 68.0 * glow

        # Crisp inner 1px specular rim
        rim = smoothstep(-6.0, -1.5, sd) * (1.0 - smoothstep(-1.5, 0.5, sd))
        br += 58.0 * rim
        bg += 72.0 * rim
        bb += 92.0 * rim

        # Stylized terminal chevron `>` in crisp Nordic cyan (#58c4dc)
        d1 = dist_seg(x, y, 290.0, 360.0, 485.0, 512.0)
        d2 = dist_seg(x, y, 485.0, 512.0, 290.0, 664.0)
        chev_d = min(d1, d2) - 36.0
        chev = smoothstep(2.0, -2.0, chev_d)
        if chev > 0.0:
            br = br * (1.0 - chev) + 88.0 * chev
            bg = bg * (1.0 - chev) + 196.0 * chev
            bb = bb * (1.0 - chev) + 220.0 * chev

        # Crisp yellow terminal cursor bar `_` (#facc15)
        cur_d = dist_seg(x, y, 545.0, 650.0, 720.0, 650.0) - 34.0
        cur = smoothstep(2.0, -2.0, cur_d)
        if cur > 0.0:
            br = br * (1.0 - cur) + 250.0 * cur
            bg = bg * (1.0 - cur) + 204.0 * cur
            bb = bb * (1.0 - cur) + 21.0 * cur

        idx = row_off + x * 4
        buf[idx] = int(clamp(br / 255.0) * 255.0)
        buf[idx + 1] = int(clamp(bg / 255.0) * 255.0)
        buf[idx + 2] = int(clamp(bb / 255.0) * 255.0)
        buf[idx + 3] = int(alpha * 255.0)

def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)

raw_rows = bytearray()
stride = size * 4
for y in range(size):
    raw_rows.append(0)
    raw_rows.extend(buf[y * stride:(y + 1) * stride])

ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw_rows), 6)) + chunk(b"IEND", b"")
with open(out_path, "wb") as f:
    f.write(png)
PY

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
