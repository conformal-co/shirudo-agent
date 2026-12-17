#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""Check the version orderings against the tools they copy.

    test/reference/run.py [--update] [--random N] [--seed S] [ORDERING ...]

For each ordering (default: all that have a tool) the `compare` cases of
testdata/match-cases.json, and N random pairs (default 2000), are put to
the reference tool in a container and to internal/version:

    dpkg      dpkg --compare-versions                 debian:bookworm
    rpm       rpm.labelCompare (python3-rpm)          almalinux:9
    apk       apk version -t (apk-tools 3)            alpine:3.23
    pep440    packaging.version, as pip carries it    python:3.12-slim
    maven     maven-artifact ComparableVersion        maven:3.9-eclipse-temurin-17
    composer  composer/semver, as Composer carries it composer:2
    semver    node-semver, as npm carries it          node:22-alpine

The generic ordering is shirudo's own and has no tool.

A case the tool orders gets "source": the tool and its version. A case
with a string the tool refuses keeps no source: its result is the rule
of internal/version for what is no version (before every version).
Without --update a case whose result differs from the tool's, or whose
source would change, fails the run; with it the file is rewritten.
Random pairs are not stored; one that internal/version orders other
than the tool fails the run and belongs in the file as a case.

Needs docker and go. Containers are named shield-lab-agent-ref-<pid>-* and
removed when done; they run without network, from images pulled before.
"""
import argparse
import json
import os
import random
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.dirname(os.path.dirname(HERE))
CASES = os.path.join(TOP, "testdata", "match-cases.json")

TOOLS = {
    "dpkg": ("debian:bookworm", ["sh", "/ref/dpkg.sh"]),
    "rpm": ("almalinux:9", ["python3", "-I", "/ref/rpm-labelcompare.py"]),
    "apk": ("alpine:3.23", ["sh", "/ref/apk.sh"]),
    "pep440": ("python:3.12-slim", ["python3", "-I", "/ref/pep440.py"]),
    "maven": ("maven:3.9-eclipse-temurin-17",
              ["sh", "-c", "exec java -cp \"$(ls /usr/share/maven/lib/maven-artifact-*.jar)\" /ref/Maven.java"]),
    "composer": ("composer:2", ["php", "/ref/composer.php"]),
    "semver": ("node:22-alpine", ["node", "/ref/semver.js"]),
}

# What random versions of each ordering are made of: a start, then up to
# `n` pieces.
PIECES = {
    "dpkg": (["", "", "", "1:", "2:"], ["0", "1", "2", "9", "10", "007", ".", ".", "~", "+", "a", "b", "rc", "ubuntu",
                                         "deb12u", "~bpo", "+dfsg", "Z", "-1", "-0ubuntu", "-"], 6),
    "rpm": (["", "", "", "1:", "2:"], ["0", "1", "2", "9", "10", "007", ".", ".", "~", "^", "a", "b", "rc", "el9", "_6",
                                        "git", "-1", "-0.", ".module+el9", "Z"], 6),
    "apk": ([""], ["0", "1", "2", "10", "01", ".", ".", ".", "a", "b", "_alpha", "_beta", "_pre", "_rc", "_p", "_git",
                   "_cvs", "-r0", "-r1", "-r12", "~ab12"], 5),
    "pep440": (["", "", "", "1!", "v"], ["0", "1", "2", "10", ".", ".", "a1", "b2", "rc1", ".post1", ".dev3", "+local",
                                          "+local.2", "c3", "-4", ".0", "alpha", ".beta.2", "_rc_3", "pre", ".rev5",
                                          "r6", ".dev", "post"], 4),
    "maven": ([""], ["0", "1", "2", "10", ".", ".", "-", "alpha", "beta", "a", "b", "m", "rc", "cr", "SNAPSHOT", "sp",
                     "final", "ga", "x", "jre", "RELEASE"], 5),
    "composer": (["", "", "v"], ["0", "1", "2", "10", ".", ".", ".", "-", "alpha", "beta", "RC", "rc", "dev", "p", "pl",
                                 "patch", "stable", "a", "b", "+build", "@dev"], 5),
    "semver": (["1.0.", "1.2.", "2.10.", "0.0.", "v1.2."], ["-alpha", "-beta", "-rc", ".1", ".0", ".10", "-0", "-x", "+b", "-1",
                                                             ".a", "-"], 4),
}


def dump(doc):
    """The file as it is written: one case per line."""
    out = ["{"]
    keys = list(doc)
    for i, k in enumerate(keys):
        comma = "," if i < len(keys) - 1 else ""
        v = doc[k]
        if isinstance(v, list):
            out.append(" %s: [" % json.dumps(k))
            out += ["  " + json.dumps(it, ensure_ascii=False) + ("," if j < len(v) - 1 else "") for j, it in enumerate(v)]
            out.append(" ]" + comma)
        else:
            out.append(" %s: %s%s" % (json.dumps(k), json.dumps(v, ensure_ascii=False), comma))
    out.append("}")
    return "\n".join(out) + "\n"


def rand_pairs(ordering, n, seed):
    r = random.Random("%s %d" % (ordering, seed))
    starts, pieces, most = PIECES[ordering]

    def one():
        v = r.choice(starts) + str(r.randrange(3))
        for _ in range(r.randrange(most + 1)):
            v += r.choice(pieces)
        return v

    pairs = []
    while len(pairs) < n:
        a = one()
        # Half the pairs are near each other: one piece more or changed.
        b = one() if r.randrange(2) else a + r.choice(pieces)
        pairs.append((a, b))
    return pairs


def ask(ordering, pairs):
    """The tool's verdicts for the pairs, and how it names itself."""
    image, cmd = TOOLS[ordering]
    name = "shield-lab-agent-ref-%d-%s" % (os.getpid(), ordering)
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    text = "".join("%s\t%s\n" % p for p in pairs)
    p = subprocess.run(["docker", "run", "--rm", "-i", "--cpus=2", "--name", name, "--network", "none", "-v", HERE + ":/ref:ro",
                        image] + cmd, input=text, capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit("%s: %s failed: %s" % (ordering, image, p.stderr.strip()[-2000:]))
    lines = p.stdout.splitlines()
    if not lines or not lines[0].startswith("# ") or len(lines) != len(pairs) + 1:
        sys.exit("%s: %d verdicts for %d pairs: %s" % (ordering, len(lines) - 1, len(pairs), p.stderr.strip()[-2000:]))
    return lines[1:], "%s (%s)" % (lines[0][2:], image)


def main():
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("--update", action="store_true")
    ap.add_argument("--random", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("orderings", nargs="*")
    args = ap.parse_args()
    for o in args.orderings:
        if o not in TOOLS:
            sys.exit("no tool for %r; one of %s" % (o, " ".join(TOOLS)))
    doc = json.load(open(CASES))
    rc = 0
    with tempfile.TemporaryDirectory() as tmp:
        pairs_file = os.path.join(tmp, "pairs.tsv")
        with open(pairs_file, "w") as f:
            for o in args.orderings or list(TOOLS):
                cases = [c for c in doc["compare"] if c["ordering"] == o]
                extra = rand_pairs(o, args.random, args.seed)
                verdicts, source = ask(o, [(c["a"], c["b"]) for c in cases] + extra)
                checked = changed = 0
                for c, v in zip(cases, verdicts):
                    if v == "invalid":
                        want, src = c["want"], None
                    else:
                        want, src = int(v), source
                        checked += 1
                    if want != c["want"] or src != c.get("source"):
                        changed += 1
                        if not args.update:
                            rc = 1
                            print("%s: %r ? %r: the file says %d (%s), the tool %s" % (
                                o, c["a"], c["b"], c["want"], c.get("source", "no source"), v))
                    c["want"] = want
                    c.pop("source", None)
                    if src:
                        c["source"] = src
                valid = 0
                for (a, b), v in zip(extra, verdicts[len(cases):]):
                    if v != "invalid":
                        valid += 1
                        f.write("%s\t%s\t%s\t%s\n" % (o, a, b, v))
                print("%-8s %s: %d of %d cases checked%s, %d of %d random pairs" % (
                    o, source, checked, len(cases), ", %d changed" % changed if changed else "", valid, len(extra)))
        if args.update:
            open(CASES, "w").write(dump(doc))
        # internal/version against the tools' verdicts for the random pairs.
        env = dict(os.environ, SHIRUDO_REFERENCE_PAIRS=pairs_file)
        t = subprocess.run(["go", "test", "-count=1", "-run", "^TestReferencePairs$", "./internal/version"], cwd=TOP, env=env)
        rc = rc or t.returncode
    sys.exit(rc)


if __name__ == "__main__":
    main()
