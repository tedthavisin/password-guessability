#!/usr/bin/env bash
# Download the public wordlists and the RockYou sample source into data/raw/.
set -euo pipefail
RAW="$(cd "$(dirname "$0")/.." && pwd)/data/raw"
mkdir -p "$RAW/rockyou"
cd "$RAW"

curl -sSfL -o xato-top100k.txt \
  "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/xato-net-10-million-passwords-100000.txt"
curl -sSfL -o english-20k.txt \
  "https://raw.githubusercontent.com/first20hours/google-10000-english/master/20k.txt"
wc -l xato-top100k.txt english-20k.txt

# RockYou with usage counts (56 MB download, 255 MB unpacked). Used only by scripts/build_eval_data.js.
curl -sSfL -o rockyou/rockyou-withcount.txt.tar.gz \
  "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Leaked-Databases/rockyou-withcount.txt.tar.gz"
tar -xzf rockyou/rockyou-withcount.txt.tar.gz -C rockyou
wc -l rockyou/rockyou-withcount.txt
