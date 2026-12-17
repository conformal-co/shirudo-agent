# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# rpm's order of two [epoch:]version[-release] strings, through
# rpm.labelCompare of rpm's Python binding. The string is cut as rpm's
# parseEVR cuts it: the epoch is the digits before the first colon, the
# release what follows the last hyphen. stdin: "a<TAB>b" per line;
# stdout: -1, 0 or 1 per line.
import sys
import rpm

def evr(s):
    e = None
    i = s.find(":")
    if i >= 0 and s[:i].isdigit():
        e, s = s[:i], s[i + 1:]
    elif i == 0:
        s = s[1:]
    j = s.rfind("-")
    if j >= 0:
        return (e, s[:j], s[j + 1:])
    return (e, s, None)

print("# rpm %s labelCompare" % rpm.__version__)
for line in sys.stdin:
    a, b = line.rstrip("\n").split("\t")
    print(rpm.labelCompare(evr(a), evr(b)))
