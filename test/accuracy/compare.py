#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""Compare an inventory SBOM with what each ecosystem's own tool reports
inside the test containers (pip list, npm ls, composer show,
mvn dependency:list, go version -m, docker inspect).

  test/accuracy/compare.py SBOM

The containers are those test/e2e.sh starts from the images of
testdata/, named PREFIX<image>, where PREFIX is SHIRUDO_E2E_PREFIX
(shield-lab-agent-<run id>- from test/e2e.sh). The check and the images are
the inventory test of the shirudo tree (inventory/test, 84f61f8c), which
this collector was written from.
"""

import json
import os
import re
import subprocess
import sys


PREFIX = os.environ.get("SHIRUDO_E2E_PREFIX", "shield-lab-agent-")
# Files this run copies out of its containers.
TMP = "/tmp/" + PREFIX


def sh(*cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.stdout


def comps_of(sbom, cname):
    cid = sh("docker", "inspect", "-f", "{{.Id}}", cname).strip()
    out = []
    for c in sbom["components"]:
        p = {x["name"]: x["value"] for x in c.get("properties", [])}
        if p.get("shirudo:scope") == cid:
            out.append((p.get("shirudo:ecosystem"), c.get("name"), c.get("version"),
                        [o["location"] for o in c.get("evidence", {}).get("occurrences", [])], p))
        if c["type"] == "container" and p.get("shirudo:container-id") == cid:
            out.append(("container", c.get("name"), c.get("version"), [], p))
    return cid, out


def score(label, truth, found):
    truth, found = set(truth), set(found)
    tp = truth & found
    miss = sorted(truth - found)
    extra = sorted(found - truth)
    rec = len(tp) / len(truth) if truth else 1.0
    print("  %-34s truth %4d  found %4d  matched %4d  recall %5.1f%%  extra %d" % (
        label, len(truth), len(found), len(tp), 100 * rec, len(extra)))
    if miss:
        print("    missed:", ", ".join("%s@%s" % x for x in miss[:12]), "..." if len(miss) > 12 else "")
    if extra:
        print("    extra: ", ", ".join("%s@%s" % x for x in extra[:12]), "..." if len(extra) > 12 else "")
    return len(truth), len(tp)


def norm(n):
    return re.sub(r"[-_.]+", "-", n).lower()


def main():
    sbom = json.load(open(sys.argv[1]))
    tot = [0, 0]

    def add(r):
        tot[0] += r[0]
        tot[1] += r[1]

    # docker inspect: image digest
    print("docker image identity")
    for t in ("python", "node", "php", "go", "java"):
        cid, cs = comps_of(sbom, PREFIX + t)
        img = sh("docker", "inspect", "-f", "{{.Image}}", PREFIX + t).strip()
        found = [c[2] for c in cs if c[0] == "container"]
        print("  %-8s docker %s  inventory %s  %s" % (t, img[:19], (found or ["-"])[0][:19],
                                                       "OK" if found and found[0] == img else "MISMATCH"))

    print("python (pip list, system and /opt/venv)")
    cid, cs = comps_of(sbom, PREFIX + "python")
    for py, site in (("python", "/usr/local/lib/python3.12/site-packages"), ("/opt/venv/bin/python", "/opt/venv/")):
        truth = [(norm(p["name"]), p["version"]) for p in json.loads(sh("docker", "exec", PREFIX + "python", py, "-m", "pip", "list",
                                                                          "--format=json") or "[]")]
        found = [(norm(n), v) for e, n, v, loc, _ in cs if e == "pypi" and any(l.startswith(site) for l in loc)]
        add(score("pip list " + py, truth, found))

    print("node (npm ls --all, app and global)")
    cid, cs = comps_of(sbom, PREFIX + "node")

    def flat(tree, acc):
        for n, d in (tree.get("dependencies") or {}).items():
            if d.get("version"):
                acc.add((n, d["version"]))
            flat(d, acc)
        return acc
    truth = flat(json.loads(sh("docker", "exec", "-w", "/usr/src/app", PREFIX + "node", "npm", "ls", "--all", "--json") or "{}"), set())
    found = [(n, v) for e, n, v, loc, _ in cs if e == "npm" and any(l.startswith("/usr/src/app/node_modules") for l in loc)]
    add(score("npm ls --all (/usr/src/app)", truth, found))
    truth = flat(json.loads(sh("docker", "exec", PREFIX + "node", "npm", "ls", "-g", "--all", "--json") or "{}"), set())
    # npm ls names an aliased package ("string-width-cjs": "npm:string-width@4") by
    # its alias; the inventory by the package it is, keeping the alias aside.
    found = [(p.get("shirudo:npm-alias") or n, v) for e, n, v, loc, p in cs
             if e == "npm" and any(l.startswith("/usr/local/lib/node_modules") for l in loc)]
    add(score("npm ls -g --all", truth, found))

    print("php (composer show, WordPress)")
    cid, cs = comps_of(sbom, PREFIX + "php")
    subprocess.run(["rm", "-rf", TMP + "php-vendor"])
    subprocess.run(["mkdir", "-p", TMP + "php-vendor"])
    sh("docker", "cp", PREFIX + "php:/var/www/html/vendor", TMP + "php-vendor/vendor")
    open(TMP + "php-vendor/composer.json", "w").write("{}")
    out = sh("docker", "run", "--rm", "--cpus=2", "--network", "none", "-v", TMP + "php-vendor:/app", "-w", "/app", "composer:2",
             "show", "--format=json", "--no-plugins", "--installed")
    try:
        truth = {(p["name"], p["version"].lstrip("v")) for p in json.loads(out)["installed"]}
    except ValueError:
        truth = set()
        print("    (composer show gave no JSON: %s)" % out[:80])
    found = {(n, v) for e, n, v, loc, _ in cs if e == "composer" and "/var/www/html/vendor" in loc}
    add(score("composer show (vendor/)", truth, found))
    wpv = sh("docker", "exec", PREFIX + "php", "php", "-r", 'include "/var/www/html/wp-includes/version.php"; echo $wp_version;').strip()
    truth = {("wordpress", wpv)}
    for kind, sub, f in (("plugin", "plugins/akismet/akismet.php", None), ("plugin", "plugins/hello.php", None),
                         ("theme", "themes/twentytwentyfour/style.css", None), ("theme", "themes/twentytwentythree/style.css", None),
                         ("theme", "themes/twentytwentytwo/style.css", None)):
        v = sh("docker", "exec", PREFIX + "php", "php", "-r",
               'preg_match("/^[ \\t\\/*#@]*Version:\\s*(\\S+)/mi", file_get_contents("/var/www/html/wp-content/%s"), $m); echo $m[1];' % sub).strip()
        name = sub.split("/")[1].replace(".php", "")
        truth.add((name, v))
    found = {(n, v) for e, n, v, loc, _ in cs if e and e.startswith("wordpress") and any(l.startswith("/var/www/html") for l in loc)}
    add(score("WordPress core/plugins/themes", truth, found))

    print("java (mvn dependency:list of the fat jar)")
    cid, cs = comps_of(sbom, PREFIX + "java")
    truth = set()
    for line in sh("docker", "exec", PREFIX + "java", "cat", "/app/deps.txt").splitlines():
        m = re.match(r"^\s+([\w.\-]+):([\w.\-]+):jar:([\w.\-]+):(compile|runtime)", line)
        # Spring Boot leaves the empty starter jars out of the fat jar.
        if m and not m.group(2).startswith("spring-boot-starter"):
            truth.add((m.group(1) + ":" + m.group(2), m.group(3)))
    found = set()
    for e, n, v, loc, p in cs:
        if e == "maven" and loc and "!/BOOT-INF/lib/" in loc[0]:
            purl = [c.get("purl") for c in sbom["components"] if c.get("name") == n and c.get("version") == v]
            ns = re.match(r"pkg:maven/([^/]+)/", purl[0] or "") if purl else None
            found.add(((ns.group(1) if ns else "?") + ":" + n, v))
    add(score("mvn dependency:list (group:artifact)", truth, found))
    truth_av = {(a.split(":")[1], v) for a, v in truth}
    found_av = {(a.split(":")[1], v) for a, v in found}
    score("  same, artifact:version only", truth_av, found_av)
    jv = sh("docker", "exec", PREFIX + "java", "java", "-version") or subprocess.run(
        ["docker", "exec", PREFIX + "java", "java", "-version"], capture_output=True, text=True).stderr
    m = re.search(r'version "([^"]+)"', jv)
    print("  java -version %s; inventory openjdk %s" % (m.group(1) if m else "?",
                                                     [v for e, n, v, l, p in cs if n == "openjdk"]))

    print("go (go version -m of /invgo)")
    cid, cs = comps_of(sbom, PREFIX + "go")
    truth = set()
    mi = sh("docker", "cp", PREFIX + "go:/invgo.modinfo", TMP + "invgo.modinfo")
    for line in open(TMP + "invgo.modinfo"):
        f = line.strip().split("\t")
        if f[0] == "dep":
            truth.add((f[1], f[2]))
        elif f[0].startswith("go1") or line.startswith("/invgo: go"):
            truth.add(("stdlib", line.split(": go", 1)[1].strip()))
    for binary in ("/invgo", "/invgo-stripped"):
        found = {(n, v) for e, n, v, loc, _ in cs if e == "golang" and loc == [binary] and n != "example.com/invgo"}
        add(score("go version -m " + binary, truth, found))

    print("TOTAL recall over ecosystem tools: %d / %d = %.1f%%" % (tot[1], tot[0], 100.0 * tot[1] / max(tot[0], 1)))


if __name__ == "__main__":
    main()
