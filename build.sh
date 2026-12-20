#!/bin/sh
# Build hi3861d and hi3861ctl as fully static MIPS32-EL uClibc binaries.
#
# If Docker is available, this builds using the Bootlin mips32el-uclibc toolchain
# inside a container. If mipsel-linux-gcc is already available in PATH, it builds directly.
set -e

HERE=$(cd "$(dirname "$0")" && pwd)
IMAGE=hi3861-netlink-builder

echo "==> Building Docker image ${IMAGE} with Bootlin mips32el toolchain"
docker build -t "${IMAGE}" -f "${HERE}/Dockerfile" "${HERE}"

echo "==> Compiling static MIPS binaries inside container"
docker run --rm -v "${HERE}:/src" -w /src "${IMAGE}" sh -c '
      make clean
      make CROSS_COMPILE=/opt/mips32el--uclibc--stable-2018.02-2/bin/mipsel-linux- all
    '

echo "==> Results:"
file "${HERE}/hi3861d" "${HERE}/hi3861ctl"
ls -la "${HERE}/hi3861d" "${HERE}/hi3861ctl"
