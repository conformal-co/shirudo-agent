# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# The images the build and the tests run in, pinned by digest.
# shellcheck disable=SC2034
GO_IMAGE=${GO_IMAGE:-golang:1.26.11@sha256:6e59e17a20f13c102e49d82dffab66d41cffe6c266b225d82794328aea859ab5}
# zot implements the OCI 1.1 referrers API; registry:3 (distribution
# 3.1.2) does not, and is used to check that such a registry is refused.
ZOT_IMAGE=${ZOT_IMAGE:-ghcr.io/project-zot/zot-linux-amd64:v2.1.11@sha256:52723eb39a1b045c1668cb51b789e187621e23e396e38b1d5ae0482f9dd2efaa}
DISTRIBUTION_IMAGE=${DISTRIBUTION_IMAGE:-registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c}
