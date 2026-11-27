# Build, test and cross-compile warden. Dev tooling only; nothing here publishes.
# `make release` writes dist/<os>-<arch>/warden for the four npm platforms and
# copies each binary into npm/warden-<os>-<arch>/bin/ (git-ignored). Publishing
# to npm is a separate, manual step.
VERSION := $(shell sed -n 's/^const version = "\(.*\)"/\1/p' cmd/warden/main.go)
PLATFORMS := linux-amd64:linux-x64 linux-arm64:linux-arm64 darwin-amd64:darwin-x64 darwin-arm64:darwin-arm64
LDFLAGS := -s -w

.PHONY: build test vet fmt-check race release
build:
	go build -o warden ./cmd/warden
test:
	go test -count=1 ./...
race:
	CGO_ENABLED=1 go test -race -count=1 ./...
vet:
	go vet ./...
fmt-check:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "gofmt needed"; exit 1; }
release: test vet fmt-check
	@for p in $(PLATFORMS); do \
	  goos_arch=$${p%%:*}; npmname=$${p##*:}; os=$${goos_arch%%-*}; arch=$${goos_arch##*-}; \
	  mkdir -p dist/$$npmname npm/warden-$$npmname/bin; \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$$npmname/warden ./cmd/warden || exit 1; \
	  cp dist/$$npmname/warden npm/warden-$$npmname/bin/warden; \
	done; echo "built warden $(VERSION) into dist/"
