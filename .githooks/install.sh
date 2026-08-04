#!/bin/sh
# Installs the pre-commit credential guard for THIS clone.
#
# core.hooksPath is local, per-clone git config. It is not committed and does
# not travel with the repo — committing .githooks/ installs nothing. Every
# fresh clone must run this once, or the guard is silently inert.
#
#   sh .githooks/install.sh
set -e
git config core.hooksPath .githooks
chmod +x .githooks/pre-commit .githooks/install.sh 2>/dev/null || true
echo "core.hooksPath -> $(git config core.hooksPath)"
node .githooks/credential-precommit.mjs --selftest
