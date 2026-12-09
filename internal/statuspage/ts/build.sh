#!/bin/sh
set -eu

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OUT="$DIR/../countdown.js"
TS_VERSION="5.8.3"

npx --yes --package="typescript@${TS_VERSION}" -- tsc -p "$DIR/tsconfig.json"

HASH=$(cat "$DIR/countdown.ts" "$DIR/tsconfig.json" | sha256sum | awk '{print $1}')
TMP="${OUT}.tmp"
printf '// Code generated from ts/countdown.ts (sha256:%s); DO NOT EDIT.\n' "$HASH" > "$TMP"
cat "$OUT" >> "$TMP"
mv "$TMP" "$OUT"
