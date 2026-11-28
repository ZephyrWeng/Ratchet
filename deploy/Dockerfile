# Build from the repository root:
#   docker build -f deploy/Dockerfile -t ratchet:dev .
FROM golang:1.25-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION}" \
    -o /out/ratchet ./cmd/ratchet

FROM alpine:3.20

# git is not optional: scope resolution and the sandbox both shell out to it.
RUN apk add --no-cache git ca-certificates tzdata \
    && adduser -D -u 10001 ratchet

COPY --from=build /out/ratchet /usr/local/bin/ratchet

USER ratchet
ENTRYPOINT ["/usr/local/bin/ratchet"]
