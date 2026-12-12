SERVER_URL ?= http://127.0.0.1:8080

.PHONY: test build clean

test:
	go vet ./...
	go test -v ./...

build:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags='-s -w' -o dist/p2p-relay ./cmd/relay-server
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w -H=windowsgui -X main.DefaultServerURL=$(SERVER_URL)" -o dist/p2p-peer-windows-amd64.exe ./cmd/p2p-peer
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w -X main.DefaultServerURL=$(SERVER_URL)" -o dist/p2p-peer-linux-amd64 ./cmd/p2p-peer
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w -X main.DefaultServerURL=$(SERVER_URL)" -o dist/p2p-peer-linux-arm64 ./cmd/p2p-peer

clean:
	rm -rf dist
