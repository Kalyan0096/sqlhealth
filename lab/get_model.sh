#!/usr/bin/env bash
# Download the local explainer model (M10) once. The analyzer itself never downloads
# anything; this script is the only network step, and it is not part of the shipped code.
#   Model: Qwen3-4B-Instruct-2507, Q4_K_M GGUF (~2.5 GB, Apache 2.0)
#   ./lab/get_model.sh            -> prints the path; use it as --model or SHI_MODEL
set -euo pipefail
DIR=${SHI_MODEL_DIR:-$HOME/.cache/sql-health-intelligence/models}
FILE=Qwen3-4B-Instruct-2507-Q4_K_M.gguf
mkdir -p "$DIR"
if [[ ! -s "$DIR/$FILE" ]]; then
  for repo in unsloth/Qwen3-4B-Instruct-2507-GGUF lmstudio-community/Qwen3-4B-Instruct-2507-GGUF; do
    echo "Downloading $FILE from $repo ..." >&2
    if curl -fL --retry 3 -o "$DIR/$FILE.part" "https://huggingface.co/$repo/resolve/main/$FILE"; then
      mv "$DIR/$FILE.part" "$DIR/$FILE"; break
    fi
  done
fi
[[ -s "$DIR/$FILE" ]] || { echo "download failed" >&2; exit 1; }
echo "sha256 $( (shasum -a 256 "$DIR/$FILE" 2>/dev/null || sha256sum "$DIR/$FILE") | cut -d' ' -f1)  size $(du -h "$DIR/$FILE" | cut -f1)" >&2
echo "$DIR/$FILE"
