# shirudo-agent

The service beside shirudo that decides and integrates: it inventories the
host and its containers, asks the registry's signed package indexes and vulnerability records
which packages the host needs and which of their builds it can use, applies
the operator's policy, and installs, promotes and uninstalls through upstream
`shirudo bpm`. shirudo itself only verifies, loads and enforces.

    internal/collect    host, processes, ELF, package databases, containers
    internal/lang       language ecosystems (pypi, npm, composer, jars; Ruby and .NET are roadmap)
    internal/component  a component: identities (package URLs) and properties; the distribution table
    internal/version    version ordering per ecosystem
    internal/predicate  a predicate (an OSV "affected" entry, a build's binds_to); match and resolve
    internal/match      needed and usable for every package and component; the report
    internal/registry   the OCI registry (oras-go) and its signed manifests
    internal/sig        CMS/ML-DSA-87 signatures of the data key (cloudflare/circl)
    internal/feed       the entry point, package indexes and records: sync, rollback, expiry
    internal/trusted    whether a local file is the operator's
    internal/printable  text of containers and catalogs, made safe to print
    internal/records    the record generator: OSV.dev, Ubuntu and Red Hat VEX, Debian tracker, by hand
    internal/policy     policy file, audit -> enforce promotion
    internal/apply      the plan, and converging with bpm install/uninstall
    cmd/shirudo-agent   inventory | match | plan | apply | run | approve | deny | records | image-files | bundle
    deploy/             Kubernetes and Docker integration (its own Go module)

    docs/matching.md    the model, the distribution table, what the inventory writes
    docs/registry.md    the registry: entry point, package indexes, builds, records, signatures
    docs/apply.md       how the agent converges with upstream bpm, audit and enforce
    docs/records.md     the records, how they are generated and pushed
