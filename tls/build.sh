#!/usr/bin/env bash
# Build the TLS fault peer and drivers into bin/tls. Mbed TLS releases and OpenSSL 3.0 are built
# from the release tarballs into $VENDOR (checksums in tls/VERSIONS.lock); everything else uses the
# toolchains named in tls/DESIGN.md.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
VENDOR=${VENDOR:-$ROOT/../_vendor}
GO=${GO:-/usr/local/go/bin/go}
OUT=$ROOT/bin/tls
mkdir -p "$OUT" "$OUT/java" "$OUT/dotnet"

mbedtls() { # version sha256
  local v=$1 sum=$2 d=$VENDOR/mbedtls-$1
  if [ ! -f "$d/prefix/lib/libmbedtls.a" ]; then
    mkdir -p "$d"
    local t=$d/mbedtls-$v.tar.bz2
    [ -f "$t" ] || curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors --connect-timeout 30 -o "$t" "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-$v/mbedtls-$v.tar.bz2"
    echo "$sum  $t" | sha256sum -c -
    tar -C "$d" -xjf "$t"
    cmake -S "$d/mbedtls-$v" -B "$d/build" -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$d/prefix" -DCMAKE_POSITION_INDEPENDENT_CODE=ON >/dev/null
    cmake --build "$d/build" -j"$(nproc)" >/dev/null
    cmake --install "$d/build" >/dev/null
  fi
  gcc -O2 -Wall -I"$d/prefix/include" -o "$OUT/mbedtls${v//./}_driver" "$ROOT/tls/drivers/c/mbedtls_driver.c" \
    "$d/prefix/lib/libmbedtls.a" "$d/prefix/lib/libmbedx509.a" "$d/prefix/lib/libmbedcrypto.a"
}

openssl30() { # version sha256: the 3.0 LTS line, static, next to the system OpenSSL
  local v=$1 sum=$2 d=$VENDOR/openssl-$1
  if [ ! -f "$d/openssl-$v/libssl.a" ]; then
    mkdir -p "$d"
    local t=$d/openssl-$v.tar.gz
    [ -f "$t" ] || curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors --connect-timeout 30 -o "$t" "https://github.com/openssl/openssl/releases/download/openssl-$v/openssl-$v.tar.gz"
    echo "$sum  $t" | sha256sum -c -
    tar -C "$d" -xzf "$t"
    ( cd "$d/openssl-$v" && ./Configure no-shared no-tests no-module >/dev/null && make -j"$(nproc)" build_libs >/dev/null )
  fi
  gcc -O2 -Wall -I"$d/openssl-$v/include" -o "$OUT/openssl30_driver" "$ROOT/tls/drivers/c/openssl_driver.c" \
    "$d/openssl-$v/libssl.a" "$d/openssl-$v/libcrypto.a" -ldl -pthread
}

# shellcheck source=/dev/null
. "$ROOT/tls/VERSIONS.lock"

( cd "$ROOT/tls/peer" && "$GO" build -trimpath -o "$OUT/tlspeer" . )
( cd "$ROOT/tls/drivers/go" && "$GO" build -trimpath -o "$OUT/go_driver" . )
gcc -O2 -Wall -o "$OUT/openssl_driver" "$ROOT/tls/drivers/c/openssl_driver.c" -lssl -lcrypto
gcc -O2 -Wall -o "$OUT/gnutls_driver" "$ROOT/tls/drivers/c/gnutls_driver.c" -lgnutls
mbedtls 3.6.2 "$MBEDTLS_362_SHA256"
mbedtls 3.6.8 "$MBEDTLS_368_SHA256"
openssl30 3.0.22 "$OPENSSL_3022_SHA256"
cp "$ROOT/tls/drivers/java/TlsDriver.java" "$OUT/java/"
( cd "$ROOT/tls/drivers/rust" && cargo build --release --locked -q && cp target/release/hushprobe-rustls-driver "$OUT/rustls_driver" )
( . "$VENDOR/dotnet.env" && cd "$ROOT/tls/drivers/dotnet" && dotnet build -c Release -o "$OUT/dotnet" --nologo -v q >/dev/null )
echo "built into $OUT"
