#!/bin/sh
# Records the README demo against mocked data and converts it to docs/images/demo.gif.
set -eu
cd "$(dirname "$0")/.."
rm -rf test-results/demo
npx playwright test -c playwright.demo.config.ts
video=$(find test-results/demo -name '*.webm' | head -n 1)
[ -n "$video" ] || { echo "no video recorded" >&2; exit 1; }
palette=$(mktemp --suffix=.png)
filters="fps=12,scale=900:-1:flags=lanczos"
ffmpeg -y -loglevel error -i "$video" -vf "$filters,palettegen=max_colors=256:stats_mode=diff" "$palette"
ffmpeg -y -loglevel error -i "$video" -i "$palette" \
  -lavfi "$filters [x]; [x][1:v] paletteuse=dither=none:diff_mode=rectangle" \
  docs/images/demo.gif
rm -f "$palette"
ls -lh docs/images/demo.gif
