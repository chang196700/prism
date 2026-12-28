#!/bin/sh
# Developer-only differential check. Run on the reviewed files in this checkout.
set -eu
base="$PWD/target/reference-tools"
mkdir -p "$base"
npm install --prefix "$base" --ignore-scripts --no-fund --no-audit kaitai-struct-compiler@0.11.0 yaml@2.9.1
uv pip install --target "$base/python" kaitaistruct==0.11
cargo build --locked -p prism-cli
python3 tools/check_reference.py target/debug/prism
