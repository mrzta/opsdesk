#!/bin/sh
# Build the new interface into static/app/ (not in git). Needs Node 20+ and npm.
# Used by the Dockerfile and by scripts/ci.sh.
set -eu
cd "$(dirname "$0")"
npm ci --no-audit --no-fund --loglevel=error
npm run --silent build
