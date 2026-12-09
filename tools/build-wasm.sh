#!/usr/bin/env bash
# Builds the WASM core for the app (web and worker only) and copies it to
# dist/, where ts/worker.ts imports it. dist/ is committed: the app build
# needs no Emscripten. build/wasm (with node) stays the build the tests use.
# Prints the SHA-256 of both files so a build can be compared with another.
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
