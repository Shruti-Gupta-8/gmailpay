#!/usr/bin/env bash
# Measures what each Gmail Pay step costs inside Soroban's metered Wasm VM.
# Uses the pinned builder image from SourceSeal (Rust 1.97.0 + stellar-cli 30.0.1).
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE="${BUILDER_IMAGE:-sourceseal-builder}"

echo "==> 1/3 Correctness tests (native)"
docker run --rm -v "$PWD":/src -w /src --entrypoint cargo "$IMAGE" test -q -p gmailpay

echo "==> 2/3 Building the verifier contract to Wasm"
docker run --rm -v "$PWD":/src -w /src/contracts/gmailpay "$IMAGE"
ls -lh target/wasm32v1-none/release/gmailpay.wasm

echo "==> 3/3 Measuring the cost inside Soroban's metered Wasm VM"
docker run --rm -v "$PWD":/src -w /src/contracts/costcheck --entrypoint cargo "$IMAGE" test -q -- --nocapture
