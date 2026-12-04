#!/usr/bin/env bash
# Time the M10 explainer on this Mac, using the Apple GPU (Metal). Run it in your own
# terminal (Claude's shell on the Mac is a Linux VM with no GPU):
#   cd ~/Projects/sql-health-intelligence && ./lab/mac_time_explain.sh [results/<run_id>]
# First run: creates .venv (gitignored), installs llama-cpp-python, downloads the model
# (~2.5 GB, once, to ~/.cache/sql-health-intelligence/models). Later runs skip both.
# Writes results/<run>/15_explain_mac.txt (the eval) and 15_explain_mac_time.txt (wall time, peak memory).
set -euo pipefail
cd "$(dirname "$0")/.."
[[ "$(uname -s)" == Darwin ]] || { echo "Run this on the Mac itself, not in a VM." >&2; exit 1; }
RUN=${1:-$(ls -td results/*/ | head -1)}; RUN=${RUN%/}
[[ -f "$RUN/repository.sqlite" ]] || { echo "no repository.sqlite in $RUN" >&2; exit 1; }

[[ -d .venv ]] || python3 -m venv .venv
. .venv/bin/activate
if ! python -c "import llama_cpp" 2>/dev/null; then
  echo "Installing llama-cpp-python (Metal). If no prebuilt wheel fits, pip builds it (a few minutes; needs Xcode command line tools)." >&2
  pip install -q --upgrade pip
  pip install --prefer-binary llama-cpp-python \
    --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/metal
fi
python -c "import llama_cpp; print('llama-cpp-python', llama_cpp.__version__, '| GPU offload:', llama_cpp.llama_supports_gpu_offload())"

MODEL=$(./lab/get_model.sh)
echo "Machine: $(sysctl -n machdep.cpu.brand_string), $(( $(sysctl -n hw.memsize) / 1073741824 )) GB RAM, macOS $(sw_vers -productVersion)" \
  | tee "$RUN/15_explain_mac_time.txt"
echo "Running the eval on $RUN (progress prints per finding) ..." >&2
ERR=.venv/explain_mac_stderr.txt
set +e
/usr/bin/time -l python -m analyzer.explain eval "$RUN/repository.sqlite" --model "$MODEL" \
  --report "$RUN/15_explain_mac.txt" 2> "$ERR" \
  | grep --line-buffered -E "^  #|Summary|accepted|template|verbatim|contradictions|self-test|time:|result:"
status=${PIPESTATUS[0]}
set -e
grep -E "real|maximum resident" "$ERR" >> "$RUN/15_explain_mac_time.txt" || true
if [[ $status -ne 0 ]]; then
  echo "The eval exited with $status. Last lines of its error output:" >&2; tail -20 "$ERR" >&2; exit "$status"
fi
echo "--- wall time / peak memory"; cat "$RUN/15_explain_mac_time.txt"
echo "Done. Tell Claude 'mac timing done'."
