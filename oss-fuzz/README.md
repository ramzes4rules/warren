# OSS-Fuzz project files

The files for `projects/warren/` in https://github.com/google/oss-fuzz.
Submitting them is a pull request to that repository, made by a
maintainer (OSS-Fuzz accepts projects with significant users or critical
use; until then `.github/workflows/cflite.yml` runs the same targets with
ClusterFuzzLite).

Before submitting:

1. `project.yaml`: set `primary_contact` (and `auto_ccs`) to the
   maintainers' addresses that will receive crash reports — they are
   deliberately not filled in here.
2. Check the build locally with the OSS-Fuzz helper:
   `python infra/helper.py build_fuzzers warren && python infra/helper.py check_build warren`.

The targets are listed once, in `.clusterfuzzlite/build.sh`, which
`build.sh` here calls.
