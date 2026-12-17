# The registry

Everything the agent reads about packages is standard OCI in one
namespace of a registry, `[registry] url = "oci://<registry>/<ns>"`, so
mirrors (Harbor, Artifactory, `oras copy`, `skopeo copy --all`,
air-gapped registries) carry it unchanged. The registry must implement
the OCI 1.1 referrers API (`GET /v2/<name>/referrers/<digest>`): that is
where signatures are found. A registry without it is refused, with a
message that says so; there is no fallback to the referrers tag schema
or to `sha256-<digest>.sig` tags. (zot implements the API;
`registry:3`, distribution 3.1.2, does not.)

The agent speaks to the registry with oras-go (`oras.land/oras-go/v2`):
https, plain http only to the loopback address; bearer tokens or basic
credentials as the registry's challenge asks (`[registry] credentials`,
a file `user:password`, for a mirror that wants them; anonymous
otherwise).

## TLS: what shirudo needs of the registry

shirudo's bpm fetches each build itself (`shirudo bpm install`), and it
takes a registry over https only with TLS 1.3 and a hybrid ML-KEM key
exchange: `X25519MLKEM768` (preferred) or `SecP256r1MLKEM768`. A
registry that offers neither fails the handshake, unless its exact host
name is in shirudo's `tls.classical_hosts`. shirudo's documentation
states the policy: `Documentation/security/cryptography.rst` (TLS) and
`Documentation/operate/plan/system-requirements.rst` (Network). The agent
reaching the registry does not show that shirudo can: Go's TLS client
also takes classical groups.

So the registry, or the TLS front before it, must offer
`X25519MLKEM768`. zot's own TLS listener does not; put a front before
it that does:

- A Go program on crypto/tls, Go 1.24 or later, which offers
  `X25519MLKEM768` by default: `httputil.ReverseProxy` behind
  `http.Server.ListenAndServeTLS` with `MinVersion: tls.VersionTLS13`.
- Caddy (built with Go 1.24 or later), as a reverse proxy:

  ```
  registry.example.org {
  	tls {
  		protocols tls1.3
  		curves x25519mlkem768 x25519
  	}
  	reverse_proxy 127.0.0.1:5000
  }
  ```

- nginx built with OpenSSL 3.5 or later, whose groups include
  `X25519MLKEM768`; `ssl_ecdh_curve` sets OpenSSL's group list:

  ```
  ssl_protocols TLSv1.3;
  ssl_ecdh_curve X25519MLKEM768:X25519;
  ```

Check from a host with OpenSSL 3.5 or later:
`openssl s_client -connect registry.example.org:443 -tls1_3 -groups
X25519MLKEM768 < /dev/null` must complete the handshake.

A registry on the loopback address (a test registry, a mirror on the
host itself) is the exception: the agent speaks plain http to it and
runs `shirudo bpm install` of its references with
`BPM_OCI_SCHEME=http`, upstream's switch for plain http. Every other
reference is installed with `BPM_OCI_SCHEME=https`, whatever the agent's
own environment says, so a `BPM_OCI_SCHEME=http` there never takes TLS
off for a registry the agent reached over https.

## Layout

| Repository | Tag | Content |
|---|---|---|
| `<ns>/shield-catalog` | `stable` | the entry point: an image manifest of `artifactType` `application/vnd.conformal.shield-catalog.v1+json`, its one layer the JSON below |
| `<ns>/<package>` | `<major>.<minor>.<patch>` | an **image index**: one manifest per build |
| `<ns>/<package>` | `<version>-<variant>` | each build's manifest, the upstream bpm package artifact as `shirudo bpm push` makes it |
| `<ns>/records` | the vulnerability id in lower case (`cve-2026-31431`) | one OSV record: an image manifest of `artifactType` `application/vnd.osv+json`, its one layer the record (records.md) |

The entry point's document; keys other than these (what the website
shows) are not read:

```json
{"generation": 42,
 "expires": "2027-01-01T00:00:00Z",
 "packages": [{"package": "cve-2026-31431", "aliases": ["copy-fail"]},
              {"package": "cve-2026-99567"}]}
```

`generation` rises with every publication; `expires` is when hosts stop
using it. The agent reads the entry point from `<ns>/shield-catalog:stable`
and from nowhere else, and refuses one that names a package
`shield-catalog` or `records`: those repositories are not packages'.

### The index of a package version

Annotations of the index:

| Key | Value |
|---|---|
| `dev.shirudo.package.name` | required: the package's name, its repository below the namespace (`cve-2026-31431`) |
| `dev.shirudo.package.version` | required: the release, the tag the index is published under (`1.0.1`) |
| `dev.shirudo.package.kind` | `cve`, `hardening`, `runtime-loader` or `support`; an index of any other kind is refused |
| `dev.shirudo.package.mitigates` | the vulnerability ids, comma-separated; none for hardening |
| `dev.shirudo.package.aliases` | other names, comma-separated (`copy-fail`) |
| `org.opencontainers.image.title` | one line for people |
| `org.opencontainers.image.created` | RFC 3339; required: an index older than the one accepted for the same version is refused |
| `dev.shirudo.expires` | RFC 3339; required: after it the index is not used |
| `dev.shirudo.withdrawn` | why builds left the index (`superseded-by-fix`, for one); the plan shows it |

Each entry of `manifests[]` is a build: `mediaType`
`application/vnd.oci.image.manifest.v1+json`, its `digest`, `platform`
(`os: linux`, `architecture: amd64|arm64`; a build of another
architecture is left out), and the annotations

| Key | Value |
|---|---|
| `dev.shirudo.build.variant` | the variant: letters, digits, `. _ -`; unique in the index. The build's tag is `<version>-<variant>` |
| `dev.shirudo.build.binds-to` | the predicate (matching.md): `{"purl": "pkg:generic/linux?distro=ubuntu-24.04&arch=x86_64", "ranges": [{"introduced": "6.8", "fixed": "6.9"}], "properties": {"bpf_lsm": ["active"]}}` |
| `dev.shirudo.build.mode` | `enforce` (the default) or `audit` |
| `dev.shirudo.build.runtime` | `python`, `node`, `php` or `java` for a build a language's loader applies |
| `dev.shirudo.build.requires` | the loader package it needs (`python-runtime`) |

The name and the version bind the signed index to where it is
published: the agent reads an index only from `<ns>/<name>:<version>`
with those two annotations equal to that repository's package name and
that tag, and refuses one without them. A mirror cannot serve one
version's index, signature and all, under another version's tag (an
old index, its builds withdrawn since, under a tag the host has not
seen), nor one package's index in another package's repository.

`mode`, `runtime` and `requires` are the agent's additions to the
design's annotations. An audit build is the counterpart of the enforce
build of the same architecture whose `binds-to` is the same; it is never
chosen for itself (apply.md).

A **withdrawn build**: the version's index is pushed again without it
(the tag moves, `created` rises). A host that has it installed sees it
gone from a signed index, which is knowledge, and replaces or uninstalls
it. A withdrawn version is an index without builds; the agent walks down
past up to eight of them to the newest release that has builds.

### Why builds have tags

The agent installs a build with upstream's
`shirudo bpm install oci://<registry>/<ns>/<package>:<version>-<variant>`.
Upstream `bpm install` takes no digest reference: its reference parser
(`util/bpm_oci.c`, `bpm_oci_parse_pull_ref`) refuses any reference with
`@`, and for a reference by tag it cannot check a manifest digest
(`package_install`: "direct OCI references carry the tag in this field
and cannot be digest-checked"). So the publisher tags every build
`<version>-<variant>`, and the agent closes the gap itself: before
anything is removed for a build, it resolves the tag and requires the
digest the signed index names, fetches the manifest by that digest and
the package layer, and checks both digests (`registry.Prefetch`). A tag
moved between that check and shirudo's own fetch is a window the agent
cannot close; the package is still verified by shirudo against the code
key. bpm records the tag as the installed version, which is how the agent
reads which build is installed (`bpm list --json`).

## Signatures

The entry point, every index and every record carries a detached
signature as an OCI 1.1 referrer: an image manifest with `subject` the
signed manifest, `artifactType`
`application/vnd.shirudo.signature.v1+cms`, its one layer of that media
type a CMS SignedData (RFC 5652) without content over the signed
manifest's bytes, signed with ML-DSA-87 (FIPS 204, in CMS as RFC 9882)
by the registry's **data key**. The data key is not the key that signs
BPF code. The manifest's digests cover its layer.
Build manifests are not signed this way: the signed index names their
digests, and the package inside is signed by the code key, which
shirudo checks.

The agent verifies itself, in Go (cloudflare/circl's ML-DSA-87), against
the public keys of `[registry] keys` (PEM `PUBLIC KEY` blocks,
SubjectPublicKeyInfo of id-ml-dsa-87; several for a rotation). A
signature counts when one of its signer infos verifies under one of
them: with signed attributes, over their DER as a SET, which must hold
the content type id-data and the message digest (SHA-256, -384 or -512)
of the manifest; without, over the manifest itself. Of a manifest's
referrers at most 16 are tried. Nothing in a manifest is read before
its signature verified.

A signature that OpenSSL 3.5 makes (`openssl cms -sign -binary -md
sha512` with an ML-DSA-87 key, detached) verifies; the tests keep one.

## Freshness

- The entry point's `generation` never goes back: one older than the
  highest accepted is refused, and one of the same generation with
  other bytes too. It is used until `expires`; after that nothing is
  decided (the plan says so) and nothing is changed.
- An index is refused when its `created` is older than the one accepted
  for the same version, and not used after `dev.shirudo.expires`.
- A record is refused when its OSV `modified` is older than the one
  accepted for its id, and not used after `dev.shirudo.expires`. Its
  OSV `id` must be the id its tag names (the tag in lower case).

The verified documents are kept in the view,
`/var/lib/shirudo-agent/registry.json`, so that `plan` and `apply`
decide without the network. The highest of each (the entry point's
generation and digest, each index's `created`, each record's
`modified`) is the rollback state, kept in a file of its own,
`/var/lib/shirudo-agent/rollback.json`. Both are written whole or not
at all: a new file beside the old one, synced to disk, renamed over it,
and the directory synced.

The view is a cache. A view file that cannot be read (a crash, a disk)
is logged and fetched again; until then nothing is decided, and nothing
is changed.

The rollback state is not made anew from what a registry serves: that
would let a mirror serve older documents again. A rollback state that
cannot be read stops the fetching, and `shirudo-agent run` logs it
once; the passes go on from the view there is, until its entry point
expires. The operator's step:

1. Check that `[registry] url` in the policy names the registry meant.
2. Remove `/var/lib/shirudo-agent/rollback.json` (keep a copy to look
   at).
3. `systemctl restart shirudo-agent` (or wait for the next fetch). The
   fetch takes what the registry serves, as on a first start, and
   writes a new rollback state.

## Fetching

`shirudo-agent run` asks the registry when it starts (a restart of
`shirudo-agent.service` does too, as SIGHUP does: `systemctl reload
shirudo-agent` sends it to the agent alone, not to a `shirudo` it is
running), then once per
`[registry] interval` (default `1h`, give or take a tenth); after a
failure after a minute, two, four, up to the interval. A tag that still points at the digest the
view has is only resolved (a HEAD request), not fetched again. Per
package the agent lists the tags and fetches the indexes of the newest
release, of the newest release of each major a build is installed at,
and of each version installed. Records are fetched for the ids the
fetched indexes mitigate.

Every request has deadlines: 30 seconds to connect, 15 for the TLS
handshake, 30 for the response's header once the request is sent, and
5 minutes for the whole request with oras-go's retries. A fetch of the
registry's documents ends after 10 minutes, a fetch of a build ahead of
its install (below) after 10 minutes too; what was not fetched by then
is fetched at the next one. A registry, proxy or mirror that takes the
connection and then says nothing does not hold the agent.

The tag list is not signed, so it is no knowledge: a tag list without a
release, or without a version the view has, takes nothing out of the
view, and neither does a fetch that failed (an index that does not
verify, cannot be read, or is older than the one accepted; a registry
out of reach). What the view has of such a package stays until it
expires. A package's indexes leave the view when the signed entry point
no longer lists it, or when the walk no longer needs one whose version
the tag list still names.

What the view does not have, or has only expired, unloads nothing
(apply.md): only a signed index of the installed version without the
installed build (withdrawn), a newer signed index the policy takes, or a
signed entry point that no longer lists the package replaces or
uninstalls a build.

## Publishing

The shields repository's publisher (`tools/publish`, Python, which
speaks OCI through `tools/oras.py` over a pinned oras, and its
signer) is what writes this layout; the agent has no command for it, except `records push` for
the records it generates. `internal/feed/publish.go` writes the same
documents for the tests (`test/publish`).
