#!/usr/bin/env bash
# Fetch the pinned JMRTD release from Maven Central and check its SHA-256. Requires network + Maven.
set -euo pipefail

VERSION="${JMRTD_VERSION:-0.8.9}"
# Override JMRTD_JAR_SHA256 only together with JMRTD_VERSION for an intentional version bump.
EXPECTED_SHA256="${JMRTD_JAR_SHA256:-89959D0C8CB8CF7B93699B18D135675A7B8760489BDDD924EE3174C447FA5409}"

# The plugin is named by its full coordinates, so Maven does not look up the newest release first; each attempt
# has a time limit and connection timeouts, so a stalled download is retried instead of hanging the build. Maven
# Central answers HTTP 429 to busy shared CI addresses, so the waits between attempts grow to several minutes.
PLUGIN="org.apache.maven.plugins:maven-dependency-plugin:3.7.0"
ATTEMPTS=5
echo "==> Resolving org.jmrtd:jmrtd:${VERSION} from Maven Central"
for attempt in $(seq 1 "$ATTEMPTS"); do
  if timeout 600 mvn -q -B "${PLUGIN}:get" -Dartifact="org.jmrtd:jmrtd:${VERSION}" \
      -Daether.connector.connectTimeout=30000 -Daether.connector.requestTimeout=120000; then
    break
  fi
  if [[ $attempt -eq $ATTEMPTS ]]; then
    echo "error: could not resolve org.jmrtd:jmrtd:${VERSION} after $ATTEMPTS attempts" >&2
    exit 4
  fi
  wait_s=$((30 * 2 ** (attempt - 1)))
  echo "attempt $attempt failed; retrying in ${wait_s} s" >&2
  sleep "$wait_s"
done

JAR="$HOME/.m2/repository/org/jmrtd/jmrtd/${VERSION}/jmrtd-${VERSION}.jar"
if [[ ! -f "$JAR" ]]; then
  echo "error: jar not found at $JAR" >&2
  exit 2
fi

# SHA-256 check (Linux sha256sum or macOS/Windows-compatible python)
ACTUAL="$(python3 - <<PY
import hashlib, pathlib
p = pathlib.Path(r"""$JAR""")
print(hashlib.sha256(p.read_bytes()).hexdigest().upper())
PY
)"
if [[ "$ACTUAL" != "$EXPECTED_SHA256" ]]; then
  echo "error: JMRTD ${VERSION} jar SHA-256 mismatch" >&2
  echo "  expected $EXPECTED_SHA256" >&2
  echo "  actual   $ACTUAL" >&2
  exit 3
fi

echo "Installed $JAR"
echo "SHA-256 OK ($ACTUAL)"
