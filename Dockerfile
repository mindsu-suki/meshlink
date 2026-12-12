FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG SERVER_URL=http://127.0.0.1:8080
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags='-s -w' -o /out/p2p-relay ./cmd/relay-server && \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w -H=windowsgui -X main.DefaultServerURL=${SERVER_URL}" -o /out/downloads/p2p-peer-windows-amd64.exe ./cmd/p2p-peer && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w -X main.DefaultServerURL=${SERVER_URL}" -o /out/downloads/p2p-peer-linux-amd64 ./cmd/p2p-peer && \
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w -X main.DefaultServerURL=${SERVER_URL}" -o /out/downloads/p2p-peer-linux-arm64 ./cmd/p2p-peer

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata && \
    mkdir -p /data /downloads && \
    chown 65534:65534 /data
COPY --from=builder /out/p2p-relay /usr/local/bin/p2p-relay
COPY --from=builder /out/downloads /downloads
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/p2p-relay"]
