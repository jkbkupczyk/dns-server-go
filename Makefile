SHELL = /bin/sh

run: build
	@./bin/go-dnsserver $(ARGS)

build:
	@go build -o bin/go-dnsserver ./app/.

test:
	@go test -v -timeout 30s ./...
