#!/usr/bin/env bash
# Build the .deb and .rpm packages from already-built release binaries and a
# BPF object. No root needed. Requires cargo-deb and cargo-generate-rpm:
#   cargo install --locked cargo-deb cargo-generate-rpm
#
#   cargo build --release --locked
#   ./crates/bpf/build.sh release          # or pass an object path
#   scripts/package.sh [BPF_OBJECT]
#
# Packaging metadata lives in crates/daemon/Cargo.toml
# ([package.metadata.deb] and [package.metadata.generate-rpm]); both read the
# files staged here in target/release/package/. Output: target/package/*.deb
# and *.rpm.
# PACKAGE_VERSION=X.Y.Z overrides the Cargo version (the release workflow
# passes the tag's).
set -euo pipefail

cd "$(dirname "$0")/.."

bpf_obj="${1:-${BLACKBOX_BPF_OBJECT:-}}"
if [[ -z "$bpf_obj" ]]; then
    for candidate in crates/bpf/target/bpfel-unknown-none/release/blackbox-bpf ./blackbox-bpf.o; do
        if [[ -f "$candidate" ]]; then
            bpf_obj="$candidate"
            break
        fi
    done
fi
if [[ -z "$bpf_obj" || ! -f "$bpf_obj" ]]; then
    echo "package.sh: no BPF object; build one with ./crates/bpf/build.sh release or pass its path" >&2
    exit 1
fi
for bin in blackbox blackboxd; do
    if [[ ! -x "target/release/$bin" ]]; then
        echo "package.sh: target/release/$bin missing; run cargo build --release first" >&2
        exit 1
    fi
done

stage=target/release/package
out=target/package
rm -rf "$stage" "$out"
mkdir -p "$stage" "$out"
install -m644 "$bpf_obj" "$stage/blackbox-bpf.o"
# The packages install the daemon to /usr/bin, not /usr/local/bin.
sed 's|^ExecStart=/usr/local/bin/blackboxd |ExecStart=/usr/bin/blackboxd |' \
    contrib/blackboxd.service >"$stage/blackboxd.service"
if ! grep -q '^ExecStart=/usr/bin/blackboxd ' "$stage/blackboxd.service"; then
    echo "package.sh: could not rewrite ExecStart in contrib/blackboxd.service" >&2
    exit 1
fi
chmod 644 "$stage/blackboxd.service"

deb_args=()
rpm_args=()
if [[ -n "${PACKAGE_VERSION:-}" ]]; then
    if [[ ! "$PACKAGE_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "package.sh: PACKAGE_VERSION must be X.Y.Z, got '$PACKAGE_VERSION'" >&2
        exit 1
    fi
    deb_args+=(--deb-version "$PACKAGE_VERSION-1")
    rpm_args+=(--set-metadata "version = \"$PACKAGE_VERSION\"")
fi

# The release profile already strips the binaries.
cargo deb -p blackboxd --no-build --no-strip --output "$out/" "${deb_args[@]}"
cargo generate-rpm -p crates/daemon --output "$out/" "${rpm_args[@]}"

ls -l "$out"/*.deb "$out"/*.rpm
