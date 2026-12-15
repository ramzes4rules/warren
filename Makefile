# Developer entry points. CI runs the same targets.

GO       ?= go
TOOL     := $(GO) tool -modfile=tools/go.mod
# Our own code. internal/xssh is upstream code: it is tested, but linted upstream.
OWN_PKGS := ./ssh/...
# Nested modules, which ./... does not reach into. Published, with their own
# dependencies: vt (headless emulator) and otel (OpenTelemetry metrics).
# Never imported: tuitest (TUI acceptance tests).
LIBMODS  := vt otel
SUBMODS  := $(LIBMODS) tuitest
SUBTOOL  := $(GO) tool -modfile=../tools/go.mod
# Container engine for the interop servers: podman or docker.
ENGINE   ?= $(shell command -v podman >/dev/null 2>&1 && echo podman || echo docker)

export CGO_ENABLED = 0

.PHONY: all check build vet lint test race fips vuln gosec licenses apidiff xssh-verify cover \
        interop-up interop interop-fips interop-bench interop-down fuzz tui

all: check

check: build vet lint xssh-verify test

build:
	$(GO) build ./...
	for m in $(SUBMODS); do (cd $$m && $(GO) build ./...) || exit 1; done

vet:
	$(GO) vet ./...
	for m in $(SUBMODS); do (cd $$m && $(GO) vet ./...) || exit 1; done

lint:
	$(TOOL) staticcheck $(OWN_PKGS)
	for m in $(SUBMODS); do (cd $$m && $(SUBTOOL) staticcheck ./...) || exit 1; done

# tuitest skips itself without WARREN_INTEROP=1: see make tui.
test:
	$(GO) test -count=1 ./...
	for m in $(SUBMODS); do (cd $$m && $(GO) test -count=1 ./...) || exit 1; done

# -race needs cgo on most platforms; run it where a C toolchain is present.
race:
	CGO_ENABLED=1 $(GO) test -race -count=1 ./...
	for m in $(LIBMODS); do (cd $$m && CGO_ENABLED=1 $(GO) test -race -count=1 ./...) || exit 1; done

# FIPS 140-3: build against the frozen Go module and refuse non-approved
# algorithms at run time. Only our packages: upstream tests use chacha20 etc.
fips:
	GOFIPS140=v1.0.0 $(GO) build ./...
	GOFIPS140=latest GODEBUG=fips140=only $(GO) test -count=1 $(OWN_PKGS)

# govulncheck does not recognise the fork as x/crypto: check its upstream version too.
vuln:
	$(TOOL) govulncheck ./...
	for m in $(LIBMODS); do (cd $$m && $(SUBTOOL) govulncheck ./...) || exit 1; done
	scripts/xssh-vulncheck.sh

gosec:
	$(TOOL) gosec -quiet -exclude-dir=internal/xssh -exclude-dir=internal/testserver -exclude-dir=internal/interop ./...
	for m in $(LIBMODS); do (cd $$m && $(SUBTOOL) gosec -quiet ./...) || exit 1; done

# Only MIT, BSD and Apache-2.0 dependencies are allowed.
# Single exception: github.com/hashicorp/go-uuid
# (MPL-2.0, unmodified) comes in through gokrb5 (ssh/auth/gssapi).
licenses:
	$(TOOL) go-licenses check ./... \
		--allowed_licenses=Apache-2.0,MIT,BSD-2-Clause,BSD-3-Clause,ISC \
		--ignore github.com/hashicorp/go-uuid
	for m in $(LIBMODS); do (cd $$m && $(SUBTOOL) go-licenses check ./... \
		--allowed_licenses=Apache-2.0,MIT,BSD-2-Clause,BSD-3-Clause,ISC \
		--ignore github.com/hashicorp/go-uuid) || exit 1; done

# Compare the public API with the last tag. Informational until v1.0.
apidiff:
	scripts/apidiff.sh

# Native Go fuzzing of every parser; FUZZTIME per target.
FUZZTIME ?= 30s
fuzz:
	$(GO) test -run=NONE -fuzz='^FuzzParseResolve$$' -fuzztime=$(FUZZTIME) ./ssh/config
	$(GO) test -run=NONE -fuzz='^FuzzKnownHosts$$' -fuzztime=$(FUZZTIME) ./ssh/hostkey
	$(GO) test -run=NONE -fuzz='^FuzzParse$$' -fuzztime=$(FUZZTIME) ./ssh/keys
	$(GO) test -run=NONE -fuzz='^FuzzParseSpec$$' -fuzztime=$(FUZZTIME) ./ssh/forward
	$(GO) test -run=NONE -fuzz='^FuzzSOCKS$$' -fuzztime=$(FUZZTIME) ./ssh/forward
	$(GO) test -run=NONE -fuzz='^FuzzAPRep$$' -fuzztime=$(FUZZTIME) ./ssh/auth/gssapi
	$(GO) test -run=NONE -fuzz='^FuzzReplies$$' -fuzztime=$(FUZZTIME) ./ssh/sftp
	$(GO) test -run=NONE -fuzz='^FuzzPaths$$' -fuzztime=$(FUZZTIME) ./ssh/sftp
	$(GO) test -run=NONE -fuzz='^FuzzDownload$$' -fuzztime=$(FUZZTIME) ./ssh/scp

xssh-verify:
	scripts/xssh-sync.sh --verify

# Unit-test coverage of the library packages; the bar is 80%.
COVER_MIN ?= 80
cover:
	$(GO) test -count=1 -coverpkg=$(OWN_PKGS) -coverprofile=coverage.out $(OWN_PKGS)
	@$(GO) tool cover -func=coverage.out | awk -v min=$(COVER_MIN) '/^total:/ { \
		sub("%", "", $$3); print "coverage: " $$3 "% (minimum " min "%)"; \
		if ($$3 + 0 < min) { print "coverage below minimum"; exit 1 } }'

interop-up:
	ENGINE=$(ENGINE) testenv/up.sh

interop:
	WARREN_INTEROP=1 $(GO) test -count=1 -run Interop ./...

# Same servers, FIPS 140-only client: FIPS profile, mlkem768nistp256 with Fedora.
interop-fips:
	WARREN_INTEROP=1 GOFIPS140=latest GODEBUG=fips140=only $(GO) test -count=1 -run Interop ./internal/interop

# Full-screen programs (htop, mc, vim, tmux, less, nano) over ssh/terminal,
# screens checked with the vt emulator. Needs make interop-up.
# make tui TUIFLAGS=-update rewrites the golden screens.
tui:
	cd tuitest && WARREN_INTEROP=1 $(GO) test -count=1 $(TUIFLAGS) ./...

# SFTP throughput against OpenSSH's sftp client on a shaped link (default
# 1 Gbit/s, 10 ms RTT); v1.0 needs at least 80%. Needs make interop-up.
interop-bench:
	ENGINE=$(ENGINE) scripts/sftp-bench.sh

interop-down:
	$(ENGINE) compose -f testenv/compose.yaml down -v
