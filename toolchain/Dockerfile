# Copyright 2026 rattle-warden contributors
# SPDX-License-Identifier: Apache-2.0
#
# What upstream's rattle/README.md asks for: gcc, Bash 4.4+, GNU coreutils 8.31+, rustup, and Bazel.
# Versions float to the newest; every download is checked against the checksum its publisher posts.
# Bazel itself is installed at bootstrap time, at the version in rattle's own .bazelversion.
FROM ubuntu:24.04

RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential ca-certificates curl git python3 xz-utils \
 && rm -rf /var/lib/apt/lists/*

RUN useradd -m builder && mkdir /work && chown builder /work
USER builder
ENV PATH=/work/bin:/home/builder/.cargo/bin:$PATH
WORKDIR /home/builder

# rustup-init, checked against rust-lang's published SHA-256. rustup then installs the toolchain that
# antt's rust-toolchain.toml names, on first use.
RUN set -eu; \
    base=https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu; \
    curl -fsSL -o rustup-init "$base/rustup-init"; \
    want=$(curl -fsSL "$base/rustup-init.sha256" | cut -d' ' -f1); \
    echo "$want  rustup-init" | sha256sum -c -; \
    chmod +x rustup-init; \
    ./rustup-init -y --profile minimal --default-toolchain none; \
    rm rustup-init

WORKDIR /work
