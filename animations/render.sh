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

# render MODULE SCENE WIDTHxHEIGHT FPS OUTPUT
render() {
  module=$1
  scene=$2
  size=$3
  fps=$4
  output=$5
  media="build/manim/$scene"
  rm -rf "$media"
  # Lossless RGB clips keep colours exact and still frames identical, which keeps the GIFs small.
  uv run --project animations --locked --no-sync manim --format mp4 -r "${size%x*},${size#*x}" --fps "$fps" \
    --video-codec libx264rgb --pixel-format rgb24 --encoder-option crf=0 \
    --media_dir "$media" "animations/$module.py" "$scene"
  ffmpeg -v error -y -i "$(find "$media/videos" -name "$scene.mp4")" \
    -filter_complex '[0:v]split[a][b];[a]palettegen=max_colors=128:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle' \
    -loop 0 "docs/images/$output.gif"
  if command -v gifsicle >/dev/null; then
    gifsicle -b -O3 "docs/images/$output.gif"
  fi
}

# The step animations are 2:1 at twice the width of a documentation page, so
# they stay sharp on high-density screens. The README banner is wider (12:5)
# and runs at 20 frames per second to keep its longer GIF small.
mkdir -p build/manim
pids=""
for job in \
  hero:Hero:1680x700:20:aes-hero \
  aes_steps:StateMapping:1920x960:25:animated-state-mapping \
  aes_steps:SubBytes:1920x960:25:animated-subbytes \
  aes_steps:ShiftRows:1920x960:25:animated-shiftrows \
  aes_steps:MixColumns:1920x960:25:animated-mixcolumns \
  aes_steps:AddRoundKey:1920x960:25:animated-addroundkey \
  aes_steps:KeyExpansion:1920x960:25:animated-key-expansion; do
  IFS=: read -r module scene size fps output <<EOF_JOB
$job
EOF_JOB
  render "$module" "$scene" "$size" "$fps" "$output" > "build/manim/$scene.log" 2>&1 &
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
