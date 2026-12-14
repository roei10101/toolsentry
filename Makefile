VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test lint cover example web

build:
	go build -ldflags "$(LDFLAGS)" -o toolsentry ./cmd/toolsentry

test:
	go test -race ./...

lint:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)
	go vet ./...
	golangci-lint run ./...

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

example: build
	-./toolsentry examples/poisoned.json

# The in-browser playground: the scanner compiled to WebAssembly, the static
# page and the example manifests, written to web/dist. Go 1.24 moved
# wasm_exec.js from misc/wasm to lib/wasm, so look in both.
web:
	mkdir -p web/dist/examples
	GOOS=js GOARCH=wasm go build -trimpath -ldflags "$(LDFLAGS)" -o web/dist/playground.wasm ./web/playground
	f="$$(go env GOROOT)/lib/wasm/wasm_exec.js"; [ -f "$$f" ] || f="$$(go env GOROOT)/misc/wasm/wasm_exec.js"; cp "$$f" web/dist/
	cp web/playground/index.html web/playground/style.css web/playground/app.js web/playground/theme.js web/playground/favicon.svg web/dist/
	cp -R web/playground/fonts web/dist/
	cp examples/*.json web/dist/examples/
