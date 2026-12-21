# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
#
# What upstream's rattle/README.md asks for: gcc, Bash 4.4+, GNU coreutils 8.31+, rustup, Bazelisk as `bazel`.
# Versions float to the newest; the base image is the only floor.
FROM ubuntu:24.04

RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential ca-certificates curl git python3 xz-utils \
 && rm -rf /var/lib/apt/lists/*

# Bazelisk reads rattle's .bazelversion and fetches that Bazel.
RUN curl -fsSL -o /usr/local/bin/bazel https://github.com/bazelbuild/bazelisk/releases/latest/download/bazelisk-linux-amd64 \
 && chmod +x /usr/local/bin/bazel

RUN useradd -m builder && mkdir /work && chown builder /work
USER builder
ENV PATH=/home/builder/.cargo/bin:$PATH
# rustup installs the toolchain that antt's rust-toolchain.toml names, on first use.
RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none

WORKDIR /work
