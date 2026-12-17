# SPDX-License-Identifier: BSD-2-Clause
# One image for the cluster side: shirudo-nri, shirudo-webhook,
# shirudo-csi (and shirudo-runc, for hosts that copy it out).
#   docker build -t ghcr.io/shirudo-dev/shirudo-deploy:0.1.0 deploy/
FROM docker.io/library/golang:1.24 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN for b in shirudo-nri shirudo-webhook shirudo-csi shirudo-runc; do \
      CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/$b ./cmd/$b || exit 1; done

FROM scratch
COPY --from=build /out/ /usr/bin/
USER 65532:65532
ENTRYPOINT ["/usr/bin/shirudo-nri"]
