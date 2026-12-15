FROM gcr.io/oss-fuzz-base/base-builder-go
# The image's Go is older than go.mod needs; fetch the toolchain CI uses.
# Bump together with GO_VERSION in .github/workflows/ci.yml.
ENV GOTOOLCHAIN=go1.27.5
COPY . $SRC/warren
WORKDIR $SRC/warren
COPY .clusterfuzzlite/build.sh $SRC/
