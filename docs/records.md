# Vulnerability records

Whether a package is needed is decided by vulnerability records in OSV
format (https://ossf.github.io/osv-schema/): a subset, generated for the
vulnerabilities the catalog's packages mitigate. They stay outside the
packages, so a distribution's fix changes no package version.

## A record

```json
{"schema_version": "1.6.0",
 "id": "CVE-2024-14040",
 "modified": "2026-11-27T04:11:09Z",
 "aliases": ["GHSA-…"],
 "summary": "…",
 "affected": [
  {"package": {"purl": "pkg:deb/ubuntu/linux?distro=ubuntu-24.04"},
   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.8.0-151.151"}]}],
   "database_specific": {"source": "UBUNTU-CVE-2024-14040"}},
  {"package": {"purl": "pkg:deb/ubuntu/linux-hwe-6.14?distro=ubuntu-24.04"},
   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]},
  {"package": {"purl": "pkg:rpm/redhat/kernel?distro=rhel-9"}},
  {"package": {"purl": "pkg:rpm/redhat/kernel?distro=rhel-10"},
   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0"}]}]},
  {"package": {"purl": "pkg:rpm/redhat/kernel?distro=rhel-9"},
   "ecosystem_specific": {"properties": {"module.nf_tables": ["loaded", "builtin", "available"]}}},
  {"package": {"purl": "pkg:generic/nginx"},
   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.5.13"}, {"fixed": "1.26.2"}]}],
   "database_specific": {"source": "shirudo", "urls": ["https://nginx.org/en/security_advisories.html"]}}],
 "database_specific": {"sources": [{"id": "UBUNTU-CVE-2024-14040", "url": "…", "modified": "…"}]}}
```

- One record per vulnerability, under the id the catalog's `mitigates`
  uses. `aliases` and `upstream` are other ids it is found under.
- `package` has `purl` alone, without a version: the purl the inventory
  writes, with the `distro` qualifier of the distribution table
  (matching.md).
- `ranges` are OSV events of type `ECOSYSTEM`, in the ordering of the
  purl's type. `introduced` alone: no fix yet. No `ranges`: every version.
  `introduced 0, fixed 0`: not affected.
- `ecosystem_specific.properties` are properties the component must have
  for the entry to hold, which is where reachability goes:
  `"module.nf_tables": ["loaded", "builtin", "available"]`. They say
  whether the component is vulnerable, never whether a build can be
  applied to it: `symtab` and `build_id` belong to a build's `binds_to`.
- `database_specific` says where an entry came from: the id of the
  record it was read from, or `shirudo` and the `urls` it was written
  from. It is not read.

The agent also reads records as OSV.dev publishes them (`package.ecosystem`
and `name`), through the same table; entries of ecosystems the table does
not have, and `GIT` ranges, are left out.

## Where records come from

`shirudo-agent records build --spec records/cves.json -o DIR` generates
them. It is the only command that reads the public feeds, and it runs
where records are published, not on hosts.

| Source | Read for |
|---|---|
| OSV.dev `vulns/<CVE>`, `UBUNTU-<CVE>`, `DEBIAN-<CVE>` and the language advisories they name | Ubuntu, Debian, PyPI, npm, Maven, Packagist, … |
| OSV.dev `query` by package, the advisories that name the CVE | AlmaLinux, Rocky Linux (advisories only) |
| Ubuntu OpenVEX `vex/cve/<year>/<CVE>.json` (ubuntu-security-notices) | Ubuntu: source packages `not_affected`, `vulnerable_code_not_present` (the tracker's "not-affected"), per release: the empty range |
| Debian security tracker `tracker/data/json`, read once per build | Debian: source packages `resolved` with `fixed_version` `0` (`<not-affected>`), per release: the empty range |
| Red Hat CSAF VEX `vex/<year>/<cve>.json` | RHEL: `fixed`, `known_affected` (no fix yet: every version), `known_not_affected`, per release and per line of a package (below) |
| `affected` written by hand in the CVE list | what no feed has: WordPress core, upstream binaries |

The CVE list (`records/cves.json`):

```json
{"cves": [
  {"id": "CVE-2024-14040",
   "osv": ["GHSA-…"],
   "advisories": [{"ecosystem": "AlmaLinux:9", "name": "kernel"}],
   "redhat": {"components": ["kernel"]},
   "summary": "…", "modified": "2026-11-29T00:00:00Z",
   "affected": [{"package": {"purl": "pkg:generic/wordpress"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "6.8"}, {"fixed": "6.8.3"}]}],
                 "database_specific": {"urls": ["https://wordpress.org/news/…"]}}]}]}
```

Ubuntu's OSV record names only the packages a CVE affects; a release
it leaves out would read "nothing is known". Its VEX document, which
Ubuntu publishes beside it, says which packages are not affected, and
that alone is taken from it: its versions are the ones in the archive
now, not the first fixed ones, so fixes come from the OSV record. "Not
in release" (`component_not_present`) is not taken, and neither is a
package the document also names with another status. Debian's OSV
records leave out the same, and the tracker's one document, every
package and issue (about 92 MiB), says it. An entry of not affected
stands beside the other sources' entries and never outweighs one that
says affected.

For kernel queries, AlmaLinux and Rocky Linux can publish several
updates for the same package and distribution major. The builder keeps
each exact purl separate. When the errata all use a single range from
zero and follow the same kernel version line, the next minor's range
starts at its own kernel series (for example `5.14.0-687`). An early
AlmaLinux A update followed by the regular erratum on the same series
retains the first fix. A Rocky cloud build gets a separate range only
when its base build and erratum number agree with the regular build.
Other shapes keep their original events. The record lists all source
documents even when their ranges are consolidated.

Red Hat's document lists, in one product, several lines of one source
package, each with a fix of its own; a version past the fix of one line
says nothing about another. The converter keeps them apart:

- **minor releases.** A product named by minor (`enterprise_linux:10.1`),
  and a fix whose dist tag names one (`el9_6` in the product of RHEL 9),
  is an entry for that minor (`rhel-10.1`, `rhel-9.6`), which a RHEL host
  carries as its first identity. The entry of the release (`rhel-10`),
  which rebuilds and later minors read, has the highest fix of the
  minors, and no fix where a named minor has none: a host that is past
  the fix of its own minor and reads the release's entry is called
  affected until it is past the last one. Within a minor the first fixed
  build is the fix.
- **module streams.** A stream's range opens at `<epoch>:<stream>`
  (`1:1.24`) and ends at the stream's fix; the release's own package has
  the versions no stream claims. For nginx on RHEL 9:
  `[0, 1:1.22.1-8…)`, `[1:1.24, 1:1.24.0-4…)`, `[2:0, 2:1.20.1-22.el9_6.2)`.
  Where the document does not let the lines be told apart (a stream
  without a fix, a stream name that is no version), the entry says the
  most any line says: every version, or up to the highest fix.

`osv` are further record ids to read; `advisories` the packages whose
advisories are searched; `redhat` has the VEX document read, for the
source packages named; `affected` are entries written by hand, which need
`modified`. The output is deterministic: the same sources give the same
bytes.

An entry written by hand is held to two rules, because no feed stands
behind it:

- it names what it was written from, `database_specific.urls` (https),
  and the list is refused without;
- `internal/records/testdata/hand-cases.json` has, for the CVE and the
  purl, releases its sources call affected and releases they call fixed
  or never affected: the last unpatched and the first patched release of
  each branch. `go test ./internal/records` checks the entry against
  them and fails for an entry without cases. An entry whose sources
  call every published release affected (Apache Axis 1.x, whose last
  release is 1.4) has no release for `not_affected`: its cases name the
  package's release list in `every_release_affected` instead.

A list kept elsewhere is checked the same way against its own cases
file: `shirudo-agent records check --spec cves.json --cases
hand-cases.json` exits 1 and names each entry that fails.

Write one range per branch the sources name, not "everything below the
newest fix": WordPress patched CVE-2022-21661 in 22 branches at once,
and a site on 5.7.5 is fixed though 5.7.5 is below 5.8.3.

A record that lacks a source reads, on a host, as "nothing is known".
So the build of a CVE fails, with the URL in the error, when

- a source fails: the network, a status other than 200 and 404, a
  document that cannot be read;
- a source the list names is not there or has nothing to say: an id
  under `osv` without a record or without an entry, a package under
  `advisories` without any advisory, `redhat` without a document, or
  with one that has no product with a CPE or nothing about the packages
  named;
- no source has an entry.

The lookups made for every CVE (its id, `UBUNTU-<id>`, `DEBIAN-<id>`)
may find nothing, and a package under `advisories` may have no advisory
that names the CVE yet. `--keep-going` builds the other CVEs to show
every failure; the command still exits 1.

A source can also answer and have less than before. Where the output
directory holds the records of the build before, a record that has lost
a package (a purl) it had there is not written and the command fails,
naming the packages; `--allow-shrink` writes it. Keep the directory
between builds for this.

## How records reach a host

`shirudo-agent records push --registry oci://<registry>/<ns> --signer CMD
--key data-key.pem DIR` puts each record of the directory into the
registry as `<ns>/records:<id>` (the id in lower case): an OCI image
manifest of `artifactType` `application/vnd.osv+json` with the record as
its one layer, the annotations `org.opencontainers.image.created` and
`dev.shirudo.expires` (now plus `--expires`, default `30d`), and a
signature of the data key as an OCI 1.1 referrer (registry.md). `--signer`
is a command that reads the bytes to sign on its standard input and
writes the raw ML-DSA-87 signature, as `SHIRUDO_SIGNER` does for
packages. Each signature
is checked against `--key` before it is pushed. Pushing again is how a
record's expiry is renewed, so the records are pushed on a timer, not
only when they change. The push uses the agent's own OCI client
(oras-go); no `oras` binary is needed. Credentials, where the registry
asks: `SHIRUDO_REGISTRY_USERNAME`, `SHIRUDO_REGISTRY_PASSWORD`.

On a host the agent fetches, for each vulnerability the packages of the
entry point mitigate, `<ns>/records:<id>`, and takes it only when

- a signature among its referrers verifies under a data key of
  `[registry] keys`;
- it has not expired (`dev.shirudo.expires`);
- its OSV `modified` is not older than the one the host accepted for
  that id before: a mirror cannot serve last month's record again.

A record that is not there, expired or refused is not "no
vulnerabilities": its vulnerability is unknown, nothing new is called
needed for it, and nothing that is loaded is called not needed. With the
entry point expired no record is used at all.
