#!/bin/bash -eu
# Builds the native Go fuzz targets for ClusterFuzzLite and OSS-Fuzz
# (oss-fuzz/ holds the OSS-Fuzz project files and reuses this script).
# Each target sits alone in a fuzz_test.go file without helpers from other
# test files: the build compiles that file on its own.
cd "$SRC/warren"
# The harness the native-fuzzer conversion links against (build container
# only; the repository does not depend on it).
go get github.com/AdamKorcz/go-118-fuzz-build/testing
while read -r pkg target; do
  compile_native_go_fuzzer "github.com/ramzes4rules/warren/$pkg" "$target" "$target"
done <<'TARGETS'
ssh/config FuzzParseResolve
ssh/hostkey FuzzKnownHosts
ssh/keys FuzzParse
ssh/forward FuzzParseSpec
ssh/forward FuzzSOCKS
ssh/auth/gssapi FuzzAPRep
ssh/sftp FuzzReplies
ssh/sftp FuzzPaths
ssh/scp FuzzDownload
TARGETS
