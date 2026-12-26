#!/usr/bin/env bash
# Run the Rust parsers' fuzz targets (fuzz/) under libFuzzer and keep each
# failing input, minimised, as a regression that `cargo test` replays.
set -euo pipefail
fail() { printf '%s\n' "$*" >&2; exit 1; }

if [[ ${1:-} == --help || $# -lt 1 || $# -gt 2 ]]; then
  printf '%s\n' 'Usage: bash scripts/fuzz.sh <target|all> [seconds per target, default 300]' \
    'Needs nightly Rust and cargo-fuzz. New inputs stay in target/fuzz/corpus; failing ones are' \
    'minimised into fuzz/regressions/<target>/ and make this script exit 1.'
  [[ ${1:-} == --help ]] && exit 0 || exit 2
fi

wanted=$1
seconds=${2:-300}
[[ $seconds =~ ^[1-9][0-9]*$ ]] || fail 'Seconds must be a positive number.'
missing=()
# Listed, not run: rustup would install a missing toolchain by itself.
rustup toolchain list 2>/dev/null | grep '^nightly-[a-z]' >/dev/null || missing+=('rustup toolchain install nightly --profile minimal')
cargo fuzz --version >/dev/null 2>&1 || missing+=('cargo install cargo-fuzz --locked')
[[ ${#missing[@]} == 0 ]] || fail "$(printf '%s\n' 'Install the missing tools first:' "${missing[@]}")"

cd "$(dirname -- "${BASH_SOURCE[0]}")/.."
listed=$(cargo run --quiet --locked -p mastervpn-fuzz-targets --example targets)
selected=$listed
[[ $wanted == all ]] || selected=$(grep -E "^$wanted " <<<"$listed") ||
  fail "$(printf '%s\n' "Unknown target: $wanted. Targets:" "$(cut -d' ' -f1 <<<"$listed")")"

found=0
while read -r target max_len; do
  printf '\n== %s for %s s, inputs up to %s bytes\n' "$target" "$seconds" "$max_len"
  corpus=target/fuzz/corpus/$target
  artifacts=target/fuzz/artifacts/$target
  regressions=fuzz/regressions/$target
  rm -rf -- "$artifacts"
  mkdir -p "$corpus" "$artifacts"
  seeds=("$corpus" "fuzz/corpus/$target")
  [[ ! -d $regressions ]] || seeds+=("$regressions")
  # libFuzzer writes new inputs to the first directory only.
  if cargo +nightly fuzz run "$target" "${seeds[@]}" -- -max_total_time="$seconds" -max_len="$max_len" \
    -timeout=10 -rss_limit_mb=2048 -malloc_limit_mb=256 -artifact_prefix="$artifacts/" </dev/null; then
    continue
  fi
  failing=$(find "$artifacts" -type f -print -quit)
  [[ -n $failing ]] || fail "$target did not run."
  found=1
  # Keep the input as found when it cannot be made smaller (a timeout, say).
  minimised=$artifacts/minimised
  cargo +nightly fuzz run "$target" "$failing" -- -minimize_crash=1 -max_total_time=60 \
    -exact_artifact_path="$minimised" </dev/null || true
  [[ -s $minimised ]] || minimised=$failing
  mkdir -p "$regressions"
  cp -- "$minimised" "$regressions/$(basename -- "$failing")"
  printf 'Kept %s\n' "$regressions/$(basename -- "$failing")"
done <<<"$selected"

[[ $found == 0 ]] || fail 'Failing inputs were kept: fix the parser, then run cargo test -p mastervpn-fuzz-targets.'
