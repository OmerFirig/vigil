#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# fuzz/run.sh <target> [libFuzzer options]: e.g. fuzz/run.sh archive -max_total_time=600
# Needs a nightly toolchain and a C++ compiler, no cargo-fuzz. See README.md.
set -euo pipefail
cd "$(dirname "$0")"
t=$1; shift
export CARGO_TARGET_DIR=$PWD/../target/fuzz
RUSTFLAGS="--cfg fuzzing -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table -Cllvm-args=-sanitizer-coverage-trace-compares -Ccodegen-units=1" \
    cargo +nightly build --release --target x86_64-unknown-linux-gnu --bin "$t"
mkdir -p "../target/fuzz/corpus/$t" "../target/fuzz/found/$t"
python3 seeds.py ../target/fuzz/corpus
exec "../target/fuzz/x86_64-unknown-linux-gnu/release/$t" -artifact_prefix="../target/fuzz/found/$t/" \
    -timeout="${TIMEOUT:-20}" -rss_limit_mb=1500 "$@" "../target/fuzz/corpus/$t"
