#!/bin/sh
# Rebuild Canary.mp4. Needs Google Chrome, ffmpeg, python3 with numpy and scipy, and playwright-core (npm install).
set -e
cd "$(dirname "$0")"
mkdir -p build
python3 music.py & music=$!
node render.cjs
wait $music
ffmpeg -y -v error -i build/video.mp4 -i build/music.wav -map 0:v -map 1:a -c:v copy -c:a aac -b:a 256k -movflags +faststart -map_metadata -1 Canary.mp4
python3 verify.py
