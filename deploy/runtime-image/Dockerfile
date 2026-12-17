# SPDX-License-Identifier: BSD-2-Clause
# Runtime bundle for the webhook's "init" volume mode: a copy of a node's
# /run/shirudo-runtime taken after `shirudo upatch load` there.
#   cp -a /run/shirudo-runtime/. deploy/runtime-image/rootfs/   (on a reference node)
#   docker build -t <registry>/shirudo-runtime:<rev> deploy/runtime-image
# The files are no longer verified by shirudo once copied: sign the image
# (cosign) and give the webhook its digest. Native code (PHP extensions)
# must match the workload's C library (glibc vs musl images).
FROM docker.io/library/busybox:1.37-musl
COPY rootfs/ /shirudo-runtime/
RUN rm -f /shirudo-runtime/env && chmod -R a+rX /shirudo-runtime
USER 65532:65532
