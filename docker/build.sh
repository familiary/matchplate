#!/bin/bash
# Build the image from `git archive HEAD` -- tracked files only.
#
#   docker/build.sh [tag]
#
# Why not `docker build .`: the working tree holds corpus-derived data --
# build/ (SMDA reports of Malpedia samples), logs/ (full sample paths),
# out/ (results). A .dockerignore is a denylist, and one missed
# pattern ships them. `git archive` is an allowlist: only what is committed,
# and everything committed has passed the disclosure scan.
# Uncommitted changes are therefore NOT in the image; commit first.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$ROOT"
REV="$(git rev-parse --short HEAD)"
TAG="${1:-matchplate:$REV}"
if ! git diff --quiet HEAD -- docker/ 2>/dev/null; then
    echo "docker/ has uncommitted changes, and the image is built from HEAD --" >&2
    echo "commit them first or they will not be in the image." >&2
    exit 1
fi
git archive --format=tar HEAD \
    | docker build --build-arg MATCHPLATE_REVISION="$REV" -f docker/Dockerfile -t "$TAG" -
docker tag "$TAG" matchplate:latest
echo "built $TAG (and matchplate:latest) from $REV"
