#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
UPSTREAM_DIR="$PROJECT_DIR/.deps/scx-c-examples"

UPSTREAM_COMMIT="370b1cea95c6bb668d5b9261f069d433142b9986"

echo "Preparing upstream build environment..."

mkdir -p "$PROJECT_DIR/.deps"

if [ ! -d "$UPSTREAM_DIR/.git" ]; then
    git clone https://github.com/sched-ext/scx-c-examples.git "$UPSTREAM_DIR"
fi

cd "$UPSTREAM_DIR"
git fetch origin
git checkout "$UPSTREAM_COMMIT"

echo "Copying Dynamic Stride Scheduler files..."

cp "$PROJECT_DIR/Makefile" "$UPSTREAM_DIR/Makefile"
cp "$PROJECT_DIR/scheds/c/Makefile" "$UPSTREAM_DIR/scheds/c/Makefile"
cp "$PROJECT_DIR/scheds/c/scx_stride.bpf.c" "$UPSTREAM_DIR/scheds/c/"
cp "$PROJECT_DIR/scheds/c/scx_stride.c" "$UPSTREAM_DIR/scheds/c/"

echo "Building Dynamic Stride Scheduler..."

cd "$UPSTREAM_DIR"
make -j4 scx_stride

echo "Build completed!"
echo "Executable: $UPSTREAM_DIR/build/scheds/c/scx_stride"
