#!/bin/sh
# Installs pinned, SHA-256-verified Linux binaries for CI security checks into
# CARGO_TOOLS_DIR (default: /usr/local/bin).
#
# Usage: sh ci/install-cargo-tools.sh cargo-deny cargo-vet
set -eu

dest="${CARGO_TOOLS_DIR:-/usr/local/bin}"
arch=$(uname -m)

if [ "$#" -eq 0 ]; then
    echo "usage: install-cargo-tools.sh <cargo-deny|cargo-vet>..." >&2
    exit 2
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

install_tar() {
    tool=$1
    url=$2
    sum=$3
    entry=$4
    tar_flag=$5
    archive="$tmp/$tool.tar"
    curl --proto '=https' --tlsv1.2 -fsSL -o "$archive" "$url"
    printf '%s  %s\n' "$sum" "$archive" | sha256sum -c - >/dev/null
    tar "-x${tar_flag}f" "$archive" -C "$tmp" "$entry"
    install -m 755 "$tmp/$entry" "$dest/$tool"
}

for tool in "$@"; do
    case "$tool" in
        cargo-deny)
            version=0.20.2
            case "$arch" in
                x86_64 | amd64)
                    target=x86_64-unknown-linux-musl
                    sum=9f12ed4c49936e09b48bf862b595cde2fe64fcbd9d74dfacac6131ca824c8d5f ;;
                aarch64 | arm64)
                    target=aarch64-unknown-linux-musl
                    sum=995c82be0defc7a025cae49a2aa2644ce8245c9a3318fc4103907c6a285e8c7d ;;
                *)
                    echo "install-cargo-tools: unsupported architecture $arch" >&2
                    exit 1 ;;
            esac
            dir="cargo-deny-${version}-${target}"
            install_tar cargo-deny \
                "https://github.com/EmbarkStudios/cargo-deny/releases/download/${version}/${dir}.tar.gz" \
                "$sum" "${dir}/cargo-deny" z
            ;;
        cargo-vet)
            version=v0.10.5
            case "$arch" in
                x86_64 | amd64)
                    target=x86_64-unknown-linux-gnu
                    sum=b4f365ae6acf5f4600e3d4f39102e1ea01228e8b91690ca928324a0aadc267ae ;;
                *)
                    echo "install-cargo-tools: unsupported architecture $arch for cargo-vet" >&2
                    exit 1 ;;
            esac
            dir="cargo-vet-${target}"
            install_tar cargo-vet \
                "https://github.com/mozilla/cargo-vet/releases/download/${version}/${dir}.tar.xz" \
                "$sum" "${dir}/cargo-vet" J
            ;;
        *)
            echo "install-cargo-tools: unknown tool $tool" >&2
            exit 2 ;;
    esac
done
