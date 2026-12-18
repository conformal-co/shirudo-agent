# Converging

The agent makes shirudo's installed packages what its plan says, with
upstream's commands only:

| Command | For |
|---|---|
| `shirudo bpm list --json` | what is installed: name, version (the tag it was installed by), source |
| `shirudo bpm install oci://<registry>/<ns>/<package>:<version>-<variant>` | install a build (registry.md: why by tag) |
| `shirudo bpm uninstall <package>` | unload and remove |
| `shirudo upatch map <upatch> --json` | the audit counters of a BPF package |
| `/run/shirudo-runtime-counters/<package>.<uid>.audited` (and `.refused`) | the audit counters of a runtime patch, as the loaders count them |
| `shirudo upatch reconcile` | attach waiting uprobes when a container starts |

`bpm upgrade` is not used: it skips what was installed by reference
(source `direct`), which is everything the agent installs.

## The plan

Per package the plan names one build, by its tag, and the mode:

```json
{"generated": "2026-11-30T12:00:00Z", "by": "shirudo-agent 0.1.0",
 "packages": [
  {"name": "cve-2026-31431", "version": "1.1.0", "build": "ubuntu-24.04-kprobe",
   "tag": "1.1.0-ubuntu-24.04-kprobe", "digest": "sha256:…", "mode": "enforce"},
  {"name": "exec-guard", "version": "2.0.1", "build": "kprobe",
   "tag": "2.0.1-kprobe-audit", "digest": "sha256:…", "mode": "audit"}]}
```

It is kept in `/var/lib/shirudo-agent/desired.json` for reading;
nothing else reads it. `shirudo-agent plan` prints a summary, one line a
package: what needs approval (with the command to run), what is loaded,
what changes now, what is not loaded; `--verbose` adds the reasons, the
places and the builds' tags, `--json` prints the whole plan. Its changes are `install`, `replace` (another
build, another version, audit to enforce, a withdrawn build) and
`unload`.

**One build per package.** bpm installs a package by name once, so
where a package's components call for different builds (a kernel build
and a container's, two Alpine releases' sshd), the first one's is
installed and the plan lists the others under "Not loaded", naming the
build each needs.

**Loaders.** A language's loader (kind `runtime-loader`, or a package a
build `requires`, registry.md) is not matched for itself and has no
policy category of its own: it is installed exactly when a build the
plan installs requires it, in enforce, and unloaded when none does.
A runtime patch that waits for approval does not bring its loader.

**Whose package.** The agent changes only what it installed: source
`direct` in `bpm list` and managed in its state. A package of the same
name from a registered source, or installed by hand, is left as it is
and listed as such.

**Versions.** A package goes to the newest release with builds; a newer
major only as `[auto] majors` allows (`approve --major`). Held at an
older major, the build installed stays as it is.

**Audit and enforce** are two signed builds of a version, the audit
build the counterpart of the enforce build that binds to the same
(registry.md). Under `[auto] … = "audit"` the audit build is installed.
A package without an audit build is not installed under audit: the plan
waits for `shirudo-agent approve --enforce <package>`. A support package
(kind `support`, inventory-live) refuses nothing; the `hardening` key
decides it, and the plan says it refuses nothing. The promotion is
as before: the audit counters (`upatch map --json`, the fields
`audited`) read at every pass over `promote_after` of observed time
without a hit, and then the enforce build replaces the audit build. The
counters are read of each upatch the package loads, the load members of
`/var/lib/shirudo/bpm/packages/<package>/<tag>/upatches`; where that
directory cannot be read, of an upatch named like the package.

A runtime patch has no map. The loaders (python-runtime and node-runtime
1.2.0, php-runtime 1.1.0, the Java agents of the shields) count in
`/run/shirudo-runtime-counters`, which the agent makes root's, mode 1733,
before each install and at a reading when `/run` lost it: each process
appends one byte to `<package>.<euid>.audited` for each call the audit
build lets run that the enforce build would refuse (`.refused` for a
refusal), and creates that file, empty, when it reads the patch. The
reading sums the sizes into `audited` and `refused`, added to what the
maps hold (apply.Counters):

- no `<package>.*.audited` file: no process has the audit build yet, so
  nothing shows what enforce would refuse, and the package stays in
  audit ("has no audit counter");
- a file whose owner is not the uid its name gives, a link, or a
  directory of another owner or mode: the reading fails, and the package
  stays in audit;
- the directory gone (a boot since the last install): made again, and
  nothing is known until a process has loaded the patch.

A process in a container counts only where the directory is mounted into
it writable, beside the read-only `/run/shirudo-runtime`; one that does
not count shows nothing, and the agent cannot tell that from no hit.

**Audit for runtime patches.** Audit is a build of its own: a BPF
package's audit build differs in a `.rodata` input, a runtime patch's in
its signed binds_to document (`shirudo-binds-to/2`, `"mode": "audit"`),
which the loaders read. Every runtime patch has its audit twin
(shirudo-shields' `tools/validate`), so under `[auto] runtime =
"audit"` a runtime patch starts in audit: the loader counts what it
would refuse and lets the call run, and the promotion reads those counts
as above. A patch published without one still waits, listed with "the
package has no audit build".

**The state**, `/var/lib/shirudo-agent/state.json`, is what the agent
installed and why, the audit periods, and the approvals and denials. It
is written whole or not at all. The denials and approvals in it are
knowledge the agent cannot make anew, so without the state the agent
holds: it installs, replaces and uninstalls nothing, what is loaded
stays as it is, `plan` says why, and `shirudo-agent run` logs it once.
It holds when:

- the state file cannot be read (a crash, a disk): the pass sets it
  aside as `state.json.damaged`, and holds while that is not replaced;
- there is no state file and `bpm list` shows packages installed by
  reference (source `direct`), which may be the agent's.

A new host, without a state file and without such packages, starts as
such. The operator's step:

1. Look at `state.json.damaged` (if there is one) for the denials and
   approvals it held.
2. `shirudo-agent state reset`, which writes an empty state (it refuses
   a state that can be read), or put a good state file back.
3. Make the denials and approvals again (`shirudo-agent deny`,
   `approve`), then `systemctl restart shirudo-agent`.

After a reset the packages installed before are left as installed, as
if somebody else had installed them (the plan lists them as "Installed
by someone else, left alone"); uninstall one with `shirudo bpm uninstall <package>` to
have the agent manage it again. `approve` and `deny` refuse to write
over a state that was set aside, until it is reset.

**Missing knowledge** never unloads (matching.md): a package stays as
installed, at the build and in the mode it has, unless a signed document
says otherwise: the index of the installed version without its build
(withdrawn), a newer index the policy takes, or the entry point that no
longer lists the package. An index that is not in the view, expired or
cannot be read, and a version older than the one installed, change
nothing; the plan marks the package "kept, may still be needed", and
`--verbose` gives the reason. A loader stays while a package that stays may require
it.

## The changes

The executor (`internal/apply/converge.go`) ports what the removed
`shirudo apply` did:

- **fetch and check before removing.** Before anything is removed for a
  build, its tag must resolve to the digest the signed index names, and
  the build manifest and its package layer are fetched and their
  digests checked. A registry out of reach changes nothing.
- **replace = uninstall + install**, since bpm installs a name once;
  when the install fails, the build it replaced is installed again,
  unless the signed index withdrew it.
- **checked**: after an install, `bpm list` must show the package at the
  tag from source `direct`, since bpm answers 0 for a name it already
  has, whatever its build.
- **order**: loaders before what requires them, unloads after installs,
  loaders unloaded last.
- **one journal line per change**, `install|replace|unload <package>
  <from> -> <to> (<why>): ok|<error>`; a pass that changes nothing says
  nothing, and a second pass over what the first made changes nothing.
- **per package**: a package that fails does not hold back the others;
  it keeps the state it had and the next pass tries again, and the pass
  fails (`run --once` exits 1).
