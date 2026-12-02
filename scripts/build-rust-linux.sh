#!/bin/sh
set -eu
# Run inside the disposable Alpine validation root, or adapt homes for a Linux host.
export CARGO_HOME="${CARGO_HOME:-/toolchain/cargo}"
export RUSTUP_HOME="${RUSTUP_HOME:-/toolchain/rustup}"
export PATH="$CARGO_HOME/bin:$PATH"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export CARGO_HTTP_MULTIPLEXING=false
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/project/target-linux}"
case "$(rustc -vV)" in *unknown-linux-musl*) export RUSTFLAGS="${RUSTFLAGS:--C target-feature=-crt-static}";; esac
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
rustc --version
cargo test --workspace --exclude etherscope-preview --locked
cargo build --release -p etherscope-preview --locked
