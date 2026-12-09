#!/usr/bin/env bash
# Builds the published WASM core (web and worker loader; Node loads the same
# binary through ts/node-wasm.ts) and copies it to dist/. dist/ is committed
# so consumers need no Emscripten; CI rebuilds it and fails on any byte of
# difference. Prints the SHA-256 of both files.
#
# Usage: source ~/emsdk/emsdk_env.sh && tools/build-wasm.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/build/wasm-web"

command -v emcmake >/dev/null || { echo "emcmake not found: source the emsdk environment first"; exit 1; }

emcmake cmake -S "$ROOT" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release -DPQSB_WASM_ENVIRONMENT=web,worker >/dev/null
cmake --build "$BUILD" --target pqsb_wasm -j >/dev/null
mkdir -p "$ROOT/dist"
cp "$BUILD/pqsb.mjs" "$BUILD/pqsb.wasm" "$ROOT/dist/"
(cd "$ROOT/dist" && sha256sum pqsb.mjs pqsb.wasm)
