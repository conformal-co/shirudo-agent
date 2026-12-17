# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# PEP 440's order of two versions: packaging.version.Version, in the
# copy pip carries and uses.
import sys
import pip
from pip._vendor import packaging
from pip._vendor.packaging.version import InvalidVersion, Version

print("# packaging %s Version (pip %s)" % (packaging.__version__, pip.__version__))
for line in sys.stdin:
    a, b = line.rstrip("\n").split("\t")
    try:
        x, y = Version(a), Version(b)
    except InvalidVersion:
        print("invalid")
        continue
    print((x > y) - (x < y))
