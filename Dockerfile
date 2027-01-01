# SPDX-License-Identifier: Apache-2.0
# The shared UI bundle is the same for every platform.
FROM --platform=$BUILDPLATFORM node:24-slim AS shared-ui

WORKDIR /src
RUN npm install --global pnpm@12.31.0
COPY web/shared-ui/package.json web/shared-ui/pnpm-lock.yaml web/shared-ui/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/shared-ui ./
RUN pnpm run build:remote

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
COPY --from=shared-ui /src/dist/remote web/shared-ui/dist/remote
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -trimpath \
    -ldflags "-s -w -X github.com/Work-Fort/Pylon/cmd.Version=${VERSION}" \
    -o /out/pylon .

FROM alpine:3.25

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
