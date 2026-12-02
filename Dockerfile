# HushProbe container: every toolchain and pinned library source, ready to run.
#
#   docker build --build-arg HARNESS_COMMIT=$(git rev-parse HEAD) -t hushprobe .
#   docker run --rm hushprobe                                   # hushprobe run smoke
#   docker run --rm hushprobe hushprobe list suites
#   docker run --rm -v "$PWD/out:/out" hushprobe hushprobe run pace --log-dir /out/pace --junit /out/pace.xml
#   docker run --rm -v "$PWD/out:/out" hushprobe hushprobe run tls --log-dir /out/tls
#
# Requires network at build time: pinned library sources (gmrtd, emrtd-dotnet, dmrtd, passauf, OpenPACE,
# vsmartcard, Mbed TLS, OpenSSL 3.0) and SDKs (.NET, Dart, Node.js) are fetched by the bootstrap scripts and checked by
# commit or SHA-256; JMRTD 0.8.9 comes from Maven Central and is checked by SHA-256. The source trees stay in
# the image under /workspace/_vendor (THIRD-PARTY.md lists their licences; vsmartcard and OpenPACE are GPL).
# OpenSSL, GnuTLS, Python and OpenJDK are the Debian 13 packages; `hushprobe doctor` and every run record
# name the versions. Synthetic and emulated peers only.

FROM debian:trixie@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates openssl curl git make unzip xz-utils bzip2 libicu76 \
    openjdk-21-jdk-headless maven \
    python3 python3-venv python3-dev python3-setuptools python3-pip \
    autoconf automake libtool pkg-config libssl-dev swig gengetopt help2man build-essential \
    cmake libgnutls28-dev graphviz \
    && rm -rf /var/lib/apt/lists/*

ARG GO_VERSION=1.26.11
ARG GO_SHA256=9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec
RUN curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors --connect-timeout 30 -o /tmp/go.tgz "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" \
    && echo "${GO_SHA256}  /tmp/go.tgz" | sha256sum -c - \
    && tar -C /usr/local -xzf /tmp/go.tgz && rm /tmp/go.tgz

ARG RUST_VERSION=1.92.0
RUN curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors --connect-timeout 30 https://sh.rustup.rs -o /tmp/rustup.sh \
    && sh /tmp/rustup.sh -y --profile minimal --default-toolchain "${RUST_VERSION}" && rm /tmp/rustup.sh

ENV PATH="/usr/local/go/bin:/root/go/bin:/root/.cargo/bin:${PATH}"
ENV GOTOOLCHAIN=local
# The image has no .git; pass the commit so every run record names it: --build-arg HARNESS_COMMIT=$(git rev-parse HEAD)
ARG HARNESS_COMMIT=unknown
ENV HUSHPROBE_COMMIT=${HARNESS_COMMIT}
ENV GOPROXY=https://proxy.golang.org,direct

# The bootstrap scripts place pinned sources in ../_vendor, next to this tree.
WORKDIR /workspace/hushprobe
COPY . .

# eMRTD: pinned library sources, the independent chip, the SDKs, the CLI, and every Linux driver built once.
RUN bash scripts/bootstrap-vendor.sh \
    && bash scripts/install-jmrtd-local.sh \
    && bash scripts/bootstrap-passauf.sh \
    && bash scripts/bootstrap-vsmartcard.sh \
    && bash scripts/bootstrap-dotnet.sh \
    && bash scripts/bootstrap-dart.sh \
    && make venv \
    && go test ./classifier/... \
    && .venv/bin/python3 -m hushprobe.runner

# WebAuthn peer and relying-party drivers; TLS peer and client drivers (Mbed TLS built from release tarballs).
RUN bash scripts/bootstrap-webauthn.sh \
    && bash tls/build.sh

ENV PATH="/workspace/hushprobe/.venv/bin:${PATH}"
CMD ["hushprobe", "run", "smoke"]
