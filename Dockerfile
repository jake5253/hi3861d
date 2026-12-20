# Static MIPS32 (little-endian, uClibc) build for the Ingenic T31.
# Toolchain: bootlin mips32el--uclibc--stable-2018.02-2 (matches Ingenic T31 uClibc environment).
FROM ubuntu:focal
RUN apt-get update && apt-get install -y wget tar xz-utils make file
RUN wget -qO- https://toolchains.bootlin.com/downloads/releases/toolchains/mips32el/tarballs/mips32el--uclibc--stable-2018.02-2.tar.bz2 | tar xjf - -C /opt
ENV PATH="/opt/mips32el--uclibc--stable-2018.02-2/bin:${PATH}"
WORKDIR /src