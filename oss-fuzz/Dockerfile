FROM gcr.io/oss-fuzz-base/base-builder-go
ENV GOTOOLCHAIN=go1.27.5
RUN git clone --depth 1 https://github.com/ramzes4rules/warren $SRC/warren
COPY build.sh $SRC/
WORKDIR $SRC/warren
