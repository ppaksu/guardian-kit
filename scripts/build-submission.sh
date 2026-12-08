#!/usr/bin/env bash
# Build the exact binaries used by the macOS Agave 2.1.21 submission demo.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != "--check" ]; }; then
  echo "usage: bash scripts/build-submission.sh [--check]" >&2
  exit 2
fi

if [ "$(uname -s)" != Darwin ]; then
  echo "the current submission demo uses macOS .dylib and launchd paths" >&2
  exit 1
fi

for tool in cargo cargo-build-sbf rustup solana solana-test-validator python3 curl lsof git caffeinate; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "missing required tool: $tool" >&2
    exit 1
  fi
done

rust_version=$(rustc +1.81.0 --version) || {
  echo "install the Rust 1.81.0 toolchain with rustup before building the Geyser plugin" >&2
  exit 1
}
case "$rust_version" in
  "rustc 1.81.0 "*) ;;
  *) echo "Geyser plugin requires rustc 1.81.0; found: $rust_version" >&2; exit 1 ;;
esac

for tool in solana solana-test-validator cargo-build-sbf; do
  version=$($tool --version | sed -n '1p')
  case "$version" in
    *" 2.1.21 "*|*" 2.1.21") ;;
    *) echo "$tool must be version 2.1.21 for the root Geyser plugin; found: $version" >&2; exit 1 ;;
  esac
done

if [ "${1:-}" = "--check" ]; then
  echo "submission toolchain check passed: macOS, Agave 2.1.21, Rust 1.81.0 plugin toolchain"
  exit 0
fi

# Geyser uses a Rust trait object across the dylib boundary. The validator
# accepted the 1.81.0 build but aborted while loading a 1.99.0 build, even
# though both used agave-geyser-plugin-interface 2.1.21. Keep the plugin in a
# separate target dir so Cargo cannot reuse artifacts from the default toolchain.
CARGO_TARGET_DIR="$ROOT/target/rust181" cargo +1.81.0 build --release -p guardian-feed-plugin
cargo build --release -p guardian-feed-receiver
install -m 755 target/rust181/release/libguardian_feed_plugin.dylib \
  target/release/libguardian_feed_plugin.dylib
# Do not reuse SBF artifacts produced by another installed Solana toolchain.
# Cargo may otherwise report "Finished" while copying an incompatible cached
# sbfv2 ELF into the 2.1.21 submission deploy directory.
SBF_TARGET_DIR="$ROOT/target/sbf-2.1.21"
CARGO_TARGET_DIR="$SBF_TARGET_DIR" cargo build-sbf --arch sbfv1 \
  --manifest-path programs/gf-timelock/Cargo.toml \
  --sbf-out-dir "$ROOT/programs/gf-timelock/target/deploy"
CARGO_TARGET_DIR="$SBF_TARGET_DIR" cargo build-sbf --arch sbfv1 \
  --manifest-path programs/gf-fee-guard/Cargo.toml \
  --sbf-out-dir "$ROOT/programs/gf-fee-guard/target/deploy"
CARGO_TARGET_DIR="$SBF_TARGET_DIR" cargo build-sbf --arch sbfv1 \
  --manifest-path programs/gf-config-guard/Cargo.toml \
  --sbf-out-dir "$ROOT/programs/gf-config-guard/target/deploy"
CARGO_TARGET_DIR="$SBF_TARGET_DIR" cargo build-sbf --arch sbfv1 \
  --manifest-path programs/gf-defi-demo/Cargo.toml \
  --sbf-out-dir "$ROOT/programs/gf-defi-demo/target/deploy"
cargo build --manifest-path worker/Cargo.toml --bins --example raw_upgrade
worker_strings=$(mktemp)
trap 'rm -f "$worker_strings"' EXIT
if ! strings worker/target/debug/guardian-feed-worker >"$worker_strings"; then
  echo "could not inspect submission worker for fault-injection hooks" >&2
  exit 1
fi
if grep -E 'GUARDIAN_TEST_(UPGRADE|FEE)_POLLER_EXIT_ONCE|GUARDIAN_TEST_(UPGRADE|FEE|DEFI)_ACK_HOLD' "$worker_strings" >/dev/null; then
  echo "submission worker unexpectedly contains fault-injection hooks" >&2
  exit 1
fi

for artifact in \
  target/release/libguardian_feed_plugin.dylib \
  target/release/guardian-feed-receiver \
  programs/gf-timelock/target/deploy/gf_timelock.so \
  programs/gf-fee-guard/target/deploy/gf_fee_guard.so \
  programs/gf-config-guard/target/deploy/gf_config_guard.so \
  programs/gf-defi-demo/target/deploy/gf_defi_demo.so \
  worker/target/debug/guardian-feed-worker \
  worker/target/debug/gfctl \
  worker/target/debug/gf-fee \
  worker/target/debug/gf-config \
  worker/target/debug/gf \
  worker/target/debug/examples/raw_upgrade; do
  if [ ! -s "$artifact" ]; then
    echo "build did not produce required artifact: $artifact" >&2
    exit 1
  fi
done

echo "submission build passed: Agave 2.1.21 plugin, receiver, three SBF guards plus DeFi demo, worker, CLIs and localnet bypass probe"
