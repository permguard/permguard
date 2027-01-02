# syntax=docker/dockerfile:1
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# The Compose lab's one image (TD-3): the CLI, every Plane's server — the Platform, Authority,
# Audit, Inventory, Control and Data Planes — and the all-in-one, built from this checkout by one
# cargo command each, as the release builds them, on a small Debian with the shell, curl, jq and
# openssl the lab's bootstrap and assertions run on. Every lab service runs it, as the same non-root
# user the release images use.
#
# It is a lab image, not a release one: the release images are built by the repository's
# `Dockerfile`, static and on `scratch`, and verified at deploy (TD-4). The lab's script and the
# examples it applies are mounted at run time, so changing them never rebuilds the binaries.
#
#   docker build -f lab/compose/Dockerfile -t permguard/lab:local .
#
# `BINARY_SOURCE=prebuilt` takes the binaries from `prebuilt/linux_<arch>/` in the context instead
# of compiling them: CI builds them once, natively and cached, for every image it runs.

ARG BINARY_SOURCE=builder

FROM rust:1.97-slim-trixie AS builder

# `libprotobuf-dev` beside the compiler: the Data Plane's protocol imports the well-known types,
# which Debian ships in the -dev package (see the repository's `Dockerfile`).
# `make` for jemalloc, the allocator the Linux servers link (BUG-0056): its build script runs the
# library's own makefile, and the image carries a C compiler but no `make`.
RUN apt-get update \
 && apt-get install --no-install-recommends --yes protobuf-compiler libprotobuf-dev make \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=permguard-lab-target \
    cargo build --release --locked -p permguard-cli --bin permguard \
 && cargo build --release --locked -p permguard-control-plane-server --bin permguard-control-plane \
 && cargo build --release --locked -p permguard-data-plane-server --bin permguard-data-plane \
 && cargo build --release --locked -p permguard-all-in-one --bin permguard-all-in-one \
 && cargo build --release --locked -p permguard-platform-plane-server --bin permguard-platform-plane \
 && cargo build --release --locked -p permguard-authority-plane-server --bin permguard-authority-plane \
 && cargo build --release --locked -p permguard-audit-plane-server --bin permguard-audit-plane \
 && cargo build --release --locked -p permguard-inventory-plane-server --bin permguard-inventory-plane \
 && mkdir -p /out \
 && cp target/release/permguard target/release/permguard-control-plane \
       target/release/permguard-data-plane target/release/permguard-all-in-one \
       target/release/permguard-platform-plane target/release/permguard-authority-plane \
       target/release/permguard-audit-plane target/release/permguard-inventory-plane /out/

FROM scratch AS prebuilt
ARG TARGETARCH
COPY prebuilt/linux_${TARGETARCH}/ /out/

FROM ${BINARY_SOURCE} AS binaries

FROM debian:trixie-slim AS lab

RUN apt-get update \
 && apt-get install --no-install-recommends --yes bash ca-certificates curl jq openssl \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 65532 nonroot \
 && useradd --uid 65532 --gid 65532 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin nonroot \
 && mkdir -p /var/lib/permguard /lab /lab-requests \
 && chown 65532:65532 /var/lib/permguard /lab /lab-requests \
 && chmod 0700 /var/lib/permguard

COPY --from=binaries /out/ /usr/local/bin/
# The SPIRE server's command line, for the SPIFFE path's registrations (`permguard-lab spire`).
COPY --from=ghcr.io/spiffe/spire-server:1.16.0 /opt/spire/bin/spire-server /usr/local/bin/spire-server
COPY LICENSE /usr/share/doc/permguard/

USER 65532:65532
WORKDIR /lab
