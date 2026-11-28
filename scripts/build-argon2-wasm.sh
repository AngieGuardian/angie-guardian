#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
source_dir="$repo_root/web/argon2-reference"
asset_dir="$repo_root/web/vendor/guardian-argon2"
image='emscripten/emsdk:7.0.1@sha256:73aece2e0ab748487945ad117b79fc4d277e9f656e54fc800a9b1a0a6562715b'
runtime_name=argon2id-runtime-ae12bf24fb72c4ac.js
wasm_name=argon2id-cb989261df1c305d.wasm
worker_name=argon2id-worker-7f29b3775dcc35b0.js
runtime_sha=ae12bf24fb72c4ac7eaa8524c1fb399f913f4ef83b65078b289bd3aaceac0316
wasm_sha=cb989261df1c305d43064e583be4e02b6a4972e285bea6130ebb743b12c982d6
worker_sha=7f29b3775dcc35b091ca2f6ced746f5db96fdb8991a6c1c345becf198b458427

tmp_dir=$(mktemp -d)
trap 'rm -rf -- "$tmp_dir"' EXIT

compile=(
  /src/src/argon2.c /src/src/core.c /src/src/encoding.c /src/src/ref.c
  /src/src/blake2/blake2b.c -I/src/include -I/src/src
  -DARGON2_NO_THREADS -O3 -flto
  -sENVIRONMENT=worker -sMODULARIZE=1 -sEXPORT_NAME=GuardianArgon2Module
  '-sEXPORTED_FUNCTIONS=["_argon2_hash","_malloc","_free"]'
  '-sEXPORTED_RUNTIME_METHODS=["HEAPU8"]'
  -sFILESYSTEM=0 -sASSERTIONS=0 -sALLOW_MEMORY_GROWTH=1
  -sINITIAL_MEMORY=41943040 -sMAXIMUM_MEMORY=50331648 -sSTACK_SIZE=65536
  -o /out/argon2id.js
)

if command -v emcc >/dev/null 2>&1; then
  native_compile=("${compile[@]}")
  for i in "${!native_compile[@]}"; do
    case ${native_compile[$i]} in
      /src/*)
        native_compile[$i]="$source_dir/${native_compile[$i]#/src/}"
        ;;
      -I/src/*)
        native_compile[$i]="-I$source_dir/${native_compile[$i]#-I/src/}"
        ;;
      /out/*)
        native_compile[$i]="$tmp_dir/${native_compile[$i]#/out/}"
        ;;
    esac
  done
  emcc "${native_compile[@]}"
else
  docker run --rm \
    -v "$source_dir:/src:ro" \
    -v "$tmp_dir:/out" \
    "$image" emcc "${compile[@]}"
fi

printf '%s  %s\n' "$runtime_sha" "$tmp_dir/argon2id.js" | sha256sum --check --status
printf '%s  %s\n' "$wasm_sha" "$tmp_dir/argon2id.wasm" | sha256sum --check --status
printf '%s  %s\n' "$worker_sha" "$asset_dir/$worker_name" | sha256sum --check --status
cmp "$tmp_dir/argon2id.js" "$asset_dir/$runtime_name"
cmp "$tmp_dir/argon2id.wasm" "$asset_dir/$wasm_name"

wasm_size=$(wc -c < "$asset_dir/$wasm_name")
if (( wasm_size > 307200 )); then
  echo "Argon2id WASM is ${wasm_size} bytes; maximum is 307200" >&2
  exit 1
fi
echo "Argon2id browser assets are reproducible; WASM size: ${wasm_size} bytes"
