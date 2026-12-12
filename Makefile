.PHONY: venv vsmartcard dotnet dart test test-dotnet test-dart test-go test-python test-java test-rust test-peers smoke suite repro reproduce verify-gmrtd-pin verify-manifest

# Python deps live in a project venv so system interpreters (PEP 668) stay untouched.
VENV ?= .venv
PY := $(VENV)/bin/python3
VENV_STAMP := $(VENV)/.deps-installed
GO8 := -modfile=gomod/gmrtd-8fea245.mod -tags gmrtd_8fea245
GO132 := -modfile=gomod/gmrtd-b861835.mod -tags gmrtd_b861835
GOAUTH := -modfile=gomod/gmrtd-8d2dc5e.mod -tags gmrtd_sweep_authentic
export GOTOOLCHAIN ?= local

$(VENV_STAMP): classifier/requirements-lock.txt pyproject.toml
	python3 -m venv $(VENV)
	$(PY) -m pip install -q --require-hashes -r classifier/requirements-lock.txt
	$(PY) -m pip install -q --no-deps --no-build-isolation -e .
	touch $(VENV_STAMP)

venv: $(VENV_STAMP)

# Independent chip (OpenPACE + vsmartcard) for the positive control and cross-checks.
vsmartcard:
	bash scripts/bootstrap-vsmartcard.sh

# Pinned .NET SDK and emrtd-dotnet.
dotnet:
	bash scripts/bootstrap-dotnet.sh

# Pinned Dart SDK and dmrtd.
dart:
	bash scripts/bootstrap-dart.sh

verify-gmrtd-pin:
	bash scripts/verify_gmrtd_pin.sh

# Go tests run against all four gmrtd pins (v1.11.4 adds the trusted-chip tests).
test-go:
	go vet ./...
	go test ./...
	go vet $(GO8) ./...
	go test $(GO8) ./...
	go vet $(GO132) ./...
	go test $(GO132) ./...
	go vet $(GOAUTH) ./...
	go test $(GOAUTH) ./...

test-python: $(VENV_STAMP)
	cd classifier && ../$(PY) -m unittest test_schemas test_observability_vectors -v
	$(PY) -m unittest discover -s tests -v

test-java:
	cd drivers/jmrtd && mvn -q test

# The C# oracle against the shared vectors (uses the SDK from scripts/bootstrap-dotnet.sh).
test-dotnet:
	. ../_vendor/dotnet.env && dotnet build drivers/dotnet -c Release -o drivers/dotnet/bin/out -nologo -v q \
	  && dotnet drivers/dotnet/bin/out/EmrtdDotnetRead.dll -check-vectors testdata/observability-vectors.json

# The Dart oracle against the shared vectors (uses the SDK from scripts/bootstrap-dart.sh).
test-dart:
	. ../_vendor/dart.env && cd drivers/dart && dart pub get --enforce-lockfile > /dev/null && mkdir -p build \
	  && dart compile exe bin/dmrtd_read.dart -o build/dmrtd_read > /dev/null \
	  && cd ../.. && drivers/dart/build/dmrtd_read -check-vectors testdata/observability-vectors.json

# The Rust oracle (passauf driver) against the shared vectors (needs scripts/bootstrap-passauf.sh).
test-rust:
	cd drivers/rust && cargo build --release --locked -q
	drivers/rust/target/release/passauf_read -check-vectors testdata/observability-vectors.json

# The WebAuthn and TLS fault peers (TLS: the Go peer and the independent OpenSSL peer): every case carries exactly
# its one fault, and the delivery report says fired only when it reached the library (needs the venv from scripts/bootstrap-webauthn.sh).
WEBAUTHN_PY ?= ../_vendor/webauthn-venv/bin/python
test-peers:
	cd tls/peer && go vet ./... && go test ./...
	$(WEBAUTHN_PY) webauthn/test_authenticator.py
	$(WEBAUTHN_PY) -m unittest tls/independent/test_independent.py
	$(WEBAUTHN_PY) webauthn/independent/test_independent.py

test: test-go test-python test-java test-dotnet test-dart test-rust test-peers

smoke: verify-gmrtd-pin $(VENV_STAMP)
	bash scripts/quick_test.sh

# make suite MANIFEST=suites/pace.json
suite: $(VENV_STAMP)
	bash scripts/run_suite.sh

# Regenerate the software facts the paper reports (reproduce/out/; about 10 minutes).
reproduce: $(VENV_STAMP)
	$(PY) scripts/reproduce.py

repro:
	bash scripts/independent-repro.sh

verify-manifest: $(VENV_STAMP)
	@test -n "$(LOG_DIR)" -a -n "$(MANIFEST)" || (echo "usage: make verify-manifest LOG_DIR=logs/suite-... MANIFEST=suites/....json" && exit 1)
	$(PY) classifier/verify_manifest.py "$(LOG_DIR)" --manifest "$(MANIFEST)"
