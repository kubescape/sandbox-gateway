#!/usr/bin/env bash
# Runs the Python and TypeScript provider SDKs against the gateway's deny and
# stream-error shapes, served by mock/main.go. Needs Go, python3 and npm; no
# provider is called. Prints one JSON line per SDK call.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'kill "${mock:-}" 2>/dev/null || true; rm -rf "$work"' EXIT

(cd "$here/../../.." && go build -o "$work/mock" ./test/spike/deny-shapes/mock)
"$work/mock" -addr 127.0.0.1:18090 >"$work/mock.log" 2>&1 &
mock=$!
sleep 1

python3 -m venv "$work/venv"
"$work/venv/bin/pip" install -q --disable-pip-version-check anthropic openai boto3
(cd "$work" && "$work/venv/bin/python" -I "$here/spike.py")

mkdir -p "$work/node" && cd "$work/node"
npm init -y >/dev/null
npm install -q @anthropic-ai/sdk openai @aws-sdk/client-bedrock-runtime @smithy/node-http-handler >/dev/null
cp "$here/spike.mjs" . && node spike.mjs
