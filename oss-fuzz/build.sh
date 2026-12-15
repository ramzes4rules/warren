#!/bin/bash -eu
# The fuzz targets are maintained in the repository itself.
exec "$SRC/warren/.clusterfuzzlite/build.sh"
