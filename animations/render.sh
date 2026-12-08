#!/bin/sh
# Renders the Manim scenes in parallel and converts them to looping GIFs in docs/images/.
set -eu

cd "$(dirname "$0")/.."

if ! command -v uv >/dev/null; then
  echo "uv is required: run 'mise install' or see https://docs.astral.sh/uv/" >&2
  exit 1
fi

for font in "Inter" "JetBrains Mono"; do
  if ! fc-list : family | grep -qx "$font"; then
    echo "Missing font: $font (see animations/README.md)" >&2
    exit 1
  fi
done

if [ ! -x build/aes_trace ]; then
  echo "build/aes_trace is missing: run 'mise run build' first" >&2
  exit 1
fi

# Install the locked environment once, before the parallel renders start.
uv sync --project animations --locked --quiet

render() {
  scene=$1
  output=$2
  media="build/manim/$scene"
  # Lossless RGB clips keep colours exact and still frames identical, which keeps the GIFs small.
  uv run --project animations --locked --no-sync manim --format mp4 -r 960,480 --fps 25 \
    --video-codec libx264rgb --pixel-format rgb24 --encoder-option crf=0 \
    --media_dir "$media" animations/aes_steps.py "$scene"
  ffmpeg -v error -y -i "$media/videos/aes_steps/480p25/$scene.mp4" \
    -filter_complex '[0:v]split[a][b];[a]palettegen=max_colors=128:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle' \
    -loop 0 "docs/images/$output.gif"
  if command -v gifsicle >/dev/null; then
    gifsicle -b -O3 "docs/images/$output.gif"
  fi
}

mkdir -p build/manim
pids=""
for job in \
  StateMapping:animated-state-mapping \
  SubBytes:animated-subbytes \
  ShiftRows:animated-shiftrows \
  MixColumns:animated-mixcolumns \
  AddRoundKey:animated-addroundkey \
  KeyExpansion:animated-key-expansion; do
  scene=${job%%:*}
  render "$scene" "${job#*:}" > "build/manim/$scene.log" 2>&1 &
  pids="$pids $!:$scene"
done

failed=0
for entry in $pids; do
  scene=${entry#*:}
  if wait "${entry%%:*}"; then
    echo "rendered $scene"
  else
    echo "failed to render $scene; last lines of build/manim/$scene.log:" >&2
    tail -n 20 "build/manim/$scene.log" >&2
    failed=1
  fi
done
exit "$failed"
