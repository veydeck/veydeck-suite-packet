#!/bin/bash

set -euo pipefail

# 构建流量解析套件镜像。源码仓库只负责镜像制品，.vsp 交付包由 veydeck-suites 维护。
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if (( $# )); then
    echo "请通过 set-version.sh 设置套件版本，构建时不接受版本参数。" >&2
    exit 1
fi
VERSION="$("$REPO_ROOT/set-version.sh" --print)"
IMAGE_REPOSITORY="${IMAGE_REPOSITORY:-veydeck/packet}"
IMAGE_NAME="$IMAGE_REPOSITORY:$VERSION"

echo "Building frontend..."
pnpm -C "$REPO_ROOT/frontend" install --frozen-lockfile
pnpm -C "$REPO_ROOT/frontend" build

echo "Building Docker image: $IMAGE_NAME"
docker build -t "$IMAGE_NAME" "$REPO_ROOT"

echo "Image built: $IMAGE_NAME"
