# SPDX-License-Identifier: GPL-3.0-or-later
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -trimpath \
    -ldflags "-s -w -X github.com/Work-Fort/Pylon/cmd.Version=${VERSION}" \
    -o /out/pylon .

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 10001 -S pylon \
    && adduser -u 10001 -S -G pylon -H pylon \
    && mkdir -p /config /state \
    && chown -R pylon:pylon /config /state

COPY --from=builder /out/pylon /usr/local/bin/pylon

USER pylon:pylon

ENV PYLON_BIND=0.0.0.0 \
    PYLON_PORT=18000 \
    PYLON_LOG_STDERR=true \
    XDG_CONFIG_HOME=/config \
    XDG_STATE_HOME=/state

EXPOSE 18000

ENTRYPOINT ["/usr/local/bin/pylon"]
CMD ["daemon"]
