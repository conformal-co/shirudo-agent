# Matching

How shirudo-agent decides which package applies to which host and
component. There is one noun and one verb.

## Component

Only the inventory produces components. A component has

- **identities**: package URLs, most specific first. First how it was
  distributed (the distribution's source package, which the distribution's
  advisories name), last what it is at run time (what a loader, or shirudo
  itself, can see);
- **properties**: facts observed on this host, such as `build_id`,
  `bpf_lsm`, `btf`, `symtab`, `location`, `module.<name>`, `kconfig.<NAME>`.

      python3-jwt on Debian 12   pkg:deb/debian/pyjwt@2.6.0-1+deb12u1?distro=debian-12
                                 pkg:pypi/pyjwt@2.6.0
      kernel, Ubuntu 24.04 HWE   pkg:deb/ubuntu/linux-hwe-6.14@6.14.0-37.37~24.04.1?distro=ubuntu-24.04
                                 pkg:generic/linux@6.14.0-37?arch=x86_64&distro=ubuntu-24.04
      kernel, AlmaLinux 9.6      pkg:rpm/almalinux/kernel@5.14.0-570.12.1.el9_6?distro=almalinux-9
                                 pkg:rpm/redhat/kernel@5.14.0-570.12.1.el9_6?distro=rhel-9
                                 pkg:generic/linux@5.14.0-570.12.1?arch=x86_64&distro=rhel-9

The kernel is a component. Its last identity is `pkg:generic/linux` at the
numbers `uname -r` starts with.

## Predicate

A predicate has the shape of an OSV `affected` entry:

    purl        type/namespace/name, plus qualifiers the component must have
    ranges      { introduced, fixed | last_affected }; none: every version
    properties  name -> allowed values, e.g. bpf_lsm = ["active"]

`match(predicate, identity, properties)`: the purl names the identity, the
version is in a range under the ordering of the purl's type, and every
property has one of its allowed values.

`resolve(predicates, component)`: take the identities in order; the first
one that any predicate names decides. A distribution's statement about its
own package stands above a statement about its upstream.

| Question | Predicates | Answer |
|---|---|---|
| Needed? | the `affected` entries of the records of what a package `mitigates` | yes; no; unknown |
| Usable? | the `binds_to` of the package's builds, in order | the first that holds; none: "no build for this setup" with what is missing |

A component can need a single build for several CVEs. The first
positive answer supplies the explanation and identity. The report's
`per_cve` field records every CVE whose record names the component,
including those following that first positive answer. The installation
plan can therefore list all the matching IDs for the same build.

Needed has three answers, and the third is not the second:

- **yes**: an entry holds for the component;
- **no**: the records name the component and no entry holds: fixed, not
  affected, not reachable;
- **unknown**: there is no record of a vulnerability the package
  mitigates, or none names the component, or the entry that names it
  cannot be decided because the component's version, or a property the
  entry asks for, was not observed. The report says which.

A package that mitigates several vulnerabilities is needed when it is
needed for one of them, and not needed only when no vulnerability leaves
it unknown. A package that mitigates none (hardening) is offered wherever
a build is usable.

**Missing knowledge never unloads and never enforces.** The agent loads a
package for what is known to need it. It unloads one only on knowledge:
of every component it loaded the package for, that the component is gone
from a scope the inventory read to the end, that the records of the
vulnerabilities that called it needed now clear it, or that the catalog
has no build for it any more in the installed version or a newer one the
policy takes; or that the signed index of the installed version
withdrew its build; or that the signed entry point no longer lists the
package; or that the policy says so. An index the agent does not have
(not fetched, expired, not readable) withdraws nothing, and a version
older than the one installed replaces nothing. Everything else leaves the package
as it is, with its builds and its mode, and the plan lists it under "Not
known, so left as it is" with the reason. The agent remembers what it
loaded each package for (scope, component, build, vulnerability) in its
state.

The agent acts on components that run (loaded or in use); what is only
installed is reported.

## Needed through one component, applied through another

A record and a build need not name the same thing. A kernel shield for
a bug of sudo, polkit or sshd (an LSM hook that refuses the exploit's
condition) mitigates a record that names the program's package,
`pkg:deb/ubuntu/sudo`, and binds to the kernel, `pkg:generic/linux`. A
uprobe on a binary may bind to the file by build id while the record
names the distribution's package. The two questions stay apart:

- **needed** is asked of the records about every component of the host
  and of its containers, installed or running: needed when they call one
  needed, not needed when they name components and call none needed or
  unknown, unknown otherwise (which loads nothing and unloads nothing);
- **usable** is asked of the builds about the component they bind to:
  the kernel, or the binary.

The agent asks it this way only for a build whose component the records
do not name; a component that both name is decided by itself, as above.
A package applied so has its result on the component of the build, and
its reason says both: `needed for sudo 1.9.15p5-3ubuntu5 at host
(CVE-…: pkg:deb/ubuntu/sudo fixed 1.9.15p5-3ubuntu5.1), applied as a
kernel shield`. `plan` prints it beside the package. When sudo is
updated to the fixed version, its record says not needed, and that is
knowledge to unload; when sudo is removed, no component is named, and
the shield stays until the records or the policy say otherwise.

## Application files

A patch of an application's own code has no package to bind to. It
binds to the file it patches, by content:

    binds_to = { purl = "pkg:generic/users.py?path=/srv/app/routes/users.py",
                 properties = { file_sha256 = ["5f0e…"] } }

The purl's name is the file's base name and its `path` qualifier the
absolute path the file has where it runs: on the host, or in the
container's root. `file_sha256` lists the hashes of the file the patch
was written and tested on; a build that binds by `file_sha256` to
anything else is refused. The module the patch wraps (`app.routes.users`,
`./routes/users.js`) is the patch's business, inside its payload, and
the loader checks that it is that file (below).

The inventory does not search the disk for such files. The agent names
them: every path the registry's builds bind to by content, and every
path a package it loaded was loaded for. `shirudo-agent
inventory --files <list>` opens each in the host and in every
container's root (`/proc/<pid>/root`, as shirudo's uprobe search does,
through the worker's sandbox and with `RESOLVE_IN_ROOT`) and writes a
component of ecosystem `app-file` with the hash as
`shirudo:property:file_sha256`. In a scope where processes run, the
file counts as in use: an interpreter reads a source file and maps
nothing, so no process can be shown to have it. A file that is not
there is not there; one that is there and cannot be read (permissions,
more than 64 MiB) is a gap of its scope, so nothing loaded for it is
unloaded for want of reading it.

| The file | Usable? | What happens |
|---|---|---|
| has a hash the build lists | yes | loaded, as the policy says |
| has another hash: the code was changed | no | not loaded; one loaded for it is unloaded, "no build for this users.py (file_sha256 is …)" |
| was not hashed (a gap) | unknown | not loaded; one loaded stays |
| is gone from a scope read to the end | | one loaded for it is unloaded |

A new hash is knowledge: the inventory read the file, and the patch was
not tested on what it holds. Loading it there would enforce what is not
known, so it is not loaded until a build made and tested for the new
code is published.

**Applied?** The loader checks the same in the process: the Python and
Node loaders apply a patch file whose binds_to entry is an application
file only to the module whose file is at that path and has one of the
hashes; PHP's extension has had `gate.file_sha256`. A Java patch binds
to the application's jar the same way; inside the jar its shape checks
are patch logic.

**Images without a host agent.** `shirudo-agent image-files --root
<dir>` hashes the same files in an unpacked image, or in `/` of a build
stage, and writes the inventory, which `shirudo-agent plan --sbom` reads:
what a host agent would choose for that image. Carrying the chosen
builds into such an image (`shirudo-agent bundle`) is not available: it
is not decided whether that is a supported mode. The command and its
interface (`BundleRequest`, `Bundler` in `cmd/shirudo-agent/image.go`)
are there and say so.

## The distribution table

`internal/component/distro.go` is the one place that knows distributions:
it turns os-release into `distro` qualifiers and OSV ecosystem names into
the same qualifiers, and says who rebuilds whom.

| os-release | identities | OSV ecosystems read |
|---|---|---|
| ubuntu 24.04, 26.04 | `ubuntu-24.04` | `Ubuntu:24.04:LTS` (not `Ubuntu:Pro:*`) |
| debian 12, 13 | `debian-12` | `Debian:12` |
| rhel 9.6+, 10 | `rhel-9.6`, `rhel-9` | `Red Hat:enterprise_linux:9*`, `:10.N` as `rhel-N`; `rhel_eus`, `rhel_e4s`, `rhel_aus`, `rhel_tus`, `enterprise_linux_eus` as `rhel-N.M` |
| almalinux, rocky, ol 9.6+, 10 | its own (`almalinux-9`), then `rhel-9` | `AlmaLinux:9`, `Rocky Linux:9`; none for Oracle |
| alpine (containers) | `alpine-3.20` | `Alpine:v3.20` |
| anything else | none: no `distro`, so no record and no build names it | |

The supported hosts are Ubuntu 24.04 and 26.04, Debian 12 and 13, and
RHEL 9 and 10 with its rebuilds; Alpine only in containers. CentOS
Stream (`centos`) has no row, on purpose: it runs ahead of RHEL's minor
releases, so Red Hat's fixed versions and the RHEL builds' ranges do not
hold for its packages and its kernel. Fedora, Arch and the other
distributions have none either.

Red Hat fixes a minor release in its own line of versions. The record
generator therefore writes Red Hat's entries per minor (`rhel-9.6`,
`rhel-10.1`), which a RHEL host carries as its first identity, and under
the major (`rhel-9`, `rhel-10`) the highest fix of its minors, which the
rebuilds and a minor without an entry of its own read: a host that is
fixed in an older minor's line may then be called needed, never the
other way round (records.md).


Orderings by purl type: deb as dpkg, rpm as rpm, apk as apk-tools, npm,
golang and cargo as SemVer (a fourth number read too), pypi as PEP 440,
maven as Maven's ComparableVersion, composer as composer/semver,
everything else generic. Ruby (gem) and .NET (nuget) are roadmap: the
inventory does not read them, no build is for them, and their purls
order as generic. dpkg and PEP 440
are osv-scalibr's `semantic` orderings, which give the reference tools'
result for every case and random pair below; the others are
`internal/version`'s own, because scalibr's differ from the tools (its
rpm ordering cuts the release at the first hyphen, rpm at the last) or
do not exist (generic).

The generic ordering is shirudo's own, for `pkg:generic` (the kernel,
nginx, WordPress, OpenSSH) and for any type without an ordering:

- a version is cut into runs of digits (numbers) and runs of letters
  (words), lowered; a leading `v` and everything from a `+` on are left
  out, any other character only separates;
- the numbers it starts with are its release, zeros at their end left
  out, and releases order number by number: `6.8 < 6.8.0-149 < 6.9`,
  `1.0 = 1.0.0`;
- versions of one release order by what follows it, token by token, a
  version that has ended going on with nothing. In order: pre-release
  words (`dev`, `alpha`, `beta`, `rc`, …, and any word not known);
  nothing (the end, `0`, `final`, `ga`, `release`); post-release words
  (`post`, `p`, `pl`, `patch`, `sp`, `r`, `rev`, and a letter on its own)
  by spelling; numbers above 0;
- a single `a`, `b`, `c` or `m` is alpha, beta, rc or milestone only with
  a digit right after it (`1.0a1`); elsewhere it is a letter on its own.

So `3.0.0.beta1 < 3.0.0.rc1 < 3.0.0`, `9.6 = 9.6.0 < 9.6p1 < 9.6.1` and
`1.1.1 < 1.1.1a < 1.1.1m < 1.1.1w < 1.1.2`.

Every ordering answers for any two strings. A string that is no version
of its ecosystem (for the orderings that have a grammar: SemVer, PEP
440, apk, Composer, and dpkg, whose epoch is a number) is before every version of it, and two
such strings order by the generic rules. The generic, dpkg, rpm, apk,
SemVer, PEP 440 and Composer orderings are transitive, which
a test holds them to on random triples. Maven's is Maven's, and that is
not transitive for every string (`1a1-rc2-sp1 < 1 < 1.final.1 <
1a1-rc2-sp1` in maven-artifact 3.9); it is for versions made of numbers
and the known qualifiers.

`testdata/match-cases.json` holds the cases every implementation runs:
`compare`, `purl`, `vendors`, `osv`, `events` and `resolve`. A `compare`
case carries as `source` the reference tool that gave its result:

| Ordering | Tool | Image |
|---|---|---|
| dpkg | `dpkg --compare-versions` | `debian:bookworm` |
| rpm | `rpm.labelCompare` of rpm's Python binding | `almalinux:9` |
| apk | `apk version -t` of apk-tools 3 | `alpine:3.23` |
| pep440 | `packaging.version`, as pip carries it | `python:3.12-slim` |
| maven | `ComparableVersion` of maven-artifact | `maven:3.9-eclipse-temurin-17` |
| composer | composer/semver, as Composer carries it | `composer:2` |
| semver | node-semver, as npm carries it | `node:22-alpine` |

`test/reference/run.py` puts every `compare` case, and random pairs, to
these tools in containers and to `internal/version`, and fails on a
difference; `--update` rewrites the results and sources. A case without
a `source` is shirudo's own rule: the generic ordering, a string the
tool refuses, SemVer's fourth number. apk-tools 2 (Alpine up to 3.22)
differs from apk-tools 3 in one place the cases have: a number written
with more zeros (`1.0` and `1.00`), which it orders the other way round.

## What the inventory writes

`shirudo-agent inventory` writes CycloneDX 1.5. For matching:

- a component's first identity is its `purl`, the rest are
  `pedigree.ancestors[].purl`, in order;
- its properties are the CycloneDX properties named
  `shirudo:property:<name>`;
- the kernel is the component of type `operating-system`;
- `shirudo:scope` is `host` or a container id, `shirudo:runtime` is
  `loaded`, `in-use` or `installed`;
- how much was read is said per scope, on the document's own component
  for the host and on each `container` component. `shirudo:complete` is
  `yes` when everything was read. `shirudo:running-complete` is `yes`
  when what runs was: the package databases and every process, whatever
  became of the walk that finds what is only installed. Each
  `shirudo:gap` says what was not read (a budget that ran out, a root
  that could not be opened, a worker that was killed, a file that did
  not parse). `shirudo:scopes-complete` on the document's component says
  whether every container is listed. The agent acts on what runs, so
  what is not seen in a scope is gone only when the scope says that
  what runs there was read; a scope the document says nothing about was
  not read;
- `shirudo:not-covered` on the document's component names what the
  inventory does not speak for at all: processes that have a root of
  their own and are in no container (a chroot, a snap, a sandbox).
  Nothing is loaded for them;
- every string of the document may be a container's. Names, versions
  and locations with control characters are shown with `?` in their
  place, and a purl with one names nothing.

Whether a scope was read to its end is written with it, on
`metadata.component` for the host and on the component of type
`container` for a container:

- `shirudo:complete` is `yes` or `no`. It is `yes` only when the scope's
  package databases were read, every one of its processes was analysed,
  the walk of its file system ended within its budget and no file that
  may hold a component failed to read or to parse.
- `shirudo:gap`, once for each reason it is `no`: `time budget
  exhausted`, `read budget exhausted`, `filesystem scan budget
  exhausted`, `container root not readable`, `network or FUSE file
  system at /srv/share not read`, `not scanned (--only-container)`, `3 files not read or not parsed, the first ...`.
- `shirudo:scopes-complete` on `metadata.component` is `no` when the
  document does not list every container: with `--only-container`.

What is missing from a scope that is not complete is not known to be
gone. A scope without `shirudo:complete` is not complete. The kernel is
left out where the host's package database was not read to its end.

A process is read against the root of its scope: the host's for a
process no container runtime's cgroup names, its container's otherwise,
by the outermost container id of its cgroup path. A process of the host
whose root directory is another one (a chroot, a snap, a sandbox) is not
read, and is a gap of the host: its paths name other files in the host's
root.

Budgets are per scope. Of the scan's time (50 s, and 5 s more for each
container, ten minutes at most) the host is guaranteed 25 s and each
container 5 s; a scope may read 4 GiB, inflate 2 GiB of archives and
walk `--fs-budget` directory entries. A scope that runs out is cut
short and marked; the others have their own. Network and FUSE file
systems (NFS, CIFS, 9p, FUSE, autofs, Ceph and the like) are not read:
a server that does not answer would hold the scan for good. Such a
mount is a gap where something runs from it or where the walk would
have entered it.

How identities come about:

| Found | Identities |
|---|---|
| dpkg package | the source package (`Source`, with its version where it has its own) under the release of the root's os-release |
| rpm package | the source package (`SOURCERPM`) under each release of the table (own, then the one it rebuilds), then the binary package the same way |
| apk package | the origin |
| a file, a Python distribution, a jar, an application that a distribution package owns | the package's identities, then its own (`pkg:pypi/…`, `pkg:generic/openssh` from the version string) |
| the same, owned by no package | its own alone |
| the kernel | the kernel's source package (`linux`, `linux-hwe-6.14`, `linux-aws`, `kernel`), then `pkg:generic/linux@<numbers of the release>?arch=<machine>&distro=<release>` |
| a kernel that is not one of the distribution's own (Oracle's `kernel-uek`, ELRepo's `kernel-ml`) | its package under its own distribution alone, then `pkg:generic/linux` without a `distro`: it is no kernel of the distribution that is rebuilt, so no build names it. Unsupported: "no build" |

A release the table does not have gets the names without a `distro`
qualifier. Properties: on the kernel `bpf_lsm` (`active`, `inactive`),
`btf` (`yes`, `no`), `build_id`, `release`, `kconfig.<NAME>`,
`module.<name>` (`loaded`, `builtin`, `available`, `blocked`); on a native
file `build_id` and `symtab` (`yes`, `no`); on everything found on disk
`location`.
