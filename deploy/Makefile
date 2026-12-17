# SPDX-License-Identifier: BSD-2-Clause
BINS := shirudo-nri shirudo-webhook shirudo-csi shirudo-runc
IMAGE ?= ghcr.io/shirudo-dev/shirudo-deploy:0.1.0
GO ?= go

all: $(addprefix bin/,$(BINS))

bin/%: FORCE
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o $@ ./cmd/$*

test:
	$(GO) vet ./...
	$(GO) test ./...

image:
	docker build -t $(IMAGE) .

lint:
	helm lint helm/shirudo

.PHONY: all test image lint FORCE
