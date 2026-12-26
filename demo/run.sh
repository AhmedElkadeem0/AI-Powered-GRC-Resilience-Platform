#!/bin/bash
# Plays the demo against a fresh platform and checks every step. FAST=1: only check, about one minute, no video. Add PICTURES=1 to renew report/img/ too.
# Needs Chromium, Node 22, FFmpeg, and Ollama with all-minilm. Writes demo/demo.mp4, demo/captions.srt and report/img/.
set -e
cd "$(dirname "$0")/.."
out=$(mktemp -d); mkdir "$out/frames"
new() { python3 -c "import secrets; print(secrets.token_urlsafe(32))"; }
export GRC_RED_TOKEN=$(new) GRC_BLUE_TOKEN=$(new) GRC_DB="$out/demo.db" GRC_OLLAMA=${GRC_OLLAMA:-http://127.0.0.1:11434} GRC_AI=off GRC_MODE=standalone PYTHONDONTWRITEBYTECODE=1
# In this throw-away database everyone's password is their script token, so that one secret per person is enough.
login() { local t; t=$(.venv/bin/python -m grc.people add "$1" "$2" | sed -n 's/^  \([A-Za-z0-9_-]\{40,\}\)$/\1/p'); echo "$t" | .venv/bin/python -m grc.people password "$1" > /dev/null; echo "$t"; }
analyst=$(login "Dana Reed" analyst) ciso=$(login "Sam Hill" ciso) admin=$(login "Alex Stone" admin)
.venv/bin/uvicorn grc.api:app --host 127.0.0.1 --port 8457 > "$out/server.log" 2>&1 & server=$!
trap 'kill $server 2>/dev/null; rm -rf "$out"' EXIT
for _ in $(seq 100); do curl -sf 127.0.0.1:8457/health > /dev/null && break; sleep 0.2; done
shots=report/img; [ "$FAST" = 1 ] && [ -z "$PICTURES" ] && { mkdir "$out/shots"; shots=$out/shots; }
node demo/story.mjs http://127.0.0.1:8457 "$out" "$shots" "$analyst" "$ciso" "$admin"
if grep -q Traceback "$out/server.log"; then echo "The server had an error"; exit 1; fi
[ "$FAST" = 1 ] && exit 0
cp "$out/captions.srt" demo/captions.srt
ffmpeg -v error -y -f concat -i "$out/frames/list.txt" -vf "fps=15,scale=1280:720:force_original_aspect_ratio=decrease,pad=1280:800:0:0:color=0x18212a,subtitles=demo/captions.srt:original_size=1280x800:force_style='FontName=Noto Sans,FontSize=7.2,MarginV=6,MarginL=12,MarginR=12,Outline=0,Shadow=0'" -t "$(cat "$out/seconds")" -c:v libx264 -crf 25 -preset veryfast -pix_fmt yuv420p -movflags +faststart demo/demo.mp4
ffprobe -v error -show_entries format=duration,size -of default=nw=1 demo/demo.mp4
