#!/usr/bin/env bash
set -euo pipefail

cargo build --target wasm32-unknown-unknown --release -p paketlab-wasm
wasm-bindgen \
  --target web \
  --out-dir web/public/wasm \
  target/wasm32-unknown-unknown/release/paketlab_wasm.wasm

echo "WASM çıktıları üretildi: web/public/wasm/"
