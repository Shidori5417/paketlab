$ErrorActionPreference = "Stop"

cargo build --target wasm32-unknown-unknown --release -p paketlab-wasm
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

wasm-bindgen `
  --target web `
  --out-dir web/public/wasm `
  target/wasm32-unknown-unknown/release/paketlab_wasm.wasm
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "WASM çıktıları üretildi: web/public/wasm/"
