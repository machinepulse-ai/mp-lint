BINARY := mp-lint
BUILD_DIR := bin

.PHONY: build install test vet fmt check release clean

build:
	@mkdir -p $(BUILD_DIR)
	go build -trimpath -o $(BUILD_DIR)/$(BINARY) ./cmd/mp-lint

install:
	go install -trimpath ./cmd/mp-lint

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -s -w .

check: build
	./$(BUILD_DIR)/$(BINARY) check --all
	./$(BUILD_DIR)/$(BINARY) doctor

release:
	bash scripts/build-release.sh

clean:
	rm -rf $(BUILD_DIR) dist
