# Runtime patches in containers

shirudo loads a runtime patch on the host: the loader and its patches under
`/run/shirudo-runtime/<lang>/`, and one `KEY=VALUE` line per loaded loader in
`/run/shirudo-runtime/env` (see
`Documentation/upatches/write/runtime-patches.rst`). A container sees neither.
What is here gives every container the read-only bind mount of
`/run/shirudo-runtime` and those variables, merged with its own, with no
change to each workload:

| Where | Use | How |
|---|---|---|
| Kubernetes, containerd >= 2.0, CRI-O >= 1.30 (containerd 1.7 / CRI-O 1.26 with NRI enabled) | `shirudo-nri` (Helm `nri.enabled`, default) | NRI plugin adds mount + env when the runtime creates the container |
| Kubernetes without NRI | `shirudo-webhook` (Helm `webhook.enabled`) | Mutating webhook adds volume + env to the pod spec |
| Pod Security baseline or restricted, OpenShift restricted SCCs, webhook mode | `shirudo-csi` (Helm `csi.enabled`) | CSI inline volume serves the node's directory read-only; `csi` is allowed under restricted, `hostPath` is not |
| No node component possible (Fargate, Autopilot without allowlisting) | webhook `volume: init` | init container copies a runtime bundle image into an `emptyDir` |
| Docker >= 29.2 | `shirudo-nri` as a pre-installed Docker NRI plugin | `daemon.json` `nri-opts` |
| Docker < 29.2 | `shirudo-runc` | OCI runtime wrapper: edits `config.json`, then runs runc |

Every path takes a variable only together with the file it names. Node.js and
a JVM refuse to start when the file their variable names is missing, so the
mount and the env go in one adjustment, and a variable is dropped when its
loader is not on the host.

## Variables and merging

A container's own value is extended, never replaced, the way shirudo's
`environment.d` lines and the OpenTelemetry Operator compose them:

| Variable | Result with a value the container already has |
|---|---|
| `PYTHONPATH` | `/run/shirudo-runtime/python:<own>` (ours first: our `sitecustomize.py` must win) |
| `NODE_OPTIONS` | `<own> --require=/run/shirudo-runtime/node/loader.js` |
| `PHP_INI_SCAN_DIR` | `<own>:/run/shirudo-runtime/php/loader/conf.d` (empty own value: `:<dir>`, which keeps PHP's built-in directory) |
| `JAVA_TOOL_OPTIONS` | `<own> -javaagent:/run/shirudo-java/<name>.jar ...` (from `/run/environment.d/shirudo.conf`; mounts `/run/shirudo-java` too) |

Merging is idempotent: a value that already holds ours is left as it is, so
the webhook and the NRI plugin, or two instances of the plugin, do not stack.

The NRI plugin and `shirudo-runc` see the container's whole environment,
the image's `ENV` included. The webhook sees only the pod spec, neither the
image's `ENV` nor the node's files, so it sets a variable only where that
cannot take a value from the image or point at a file that is missing:

- `PYTHONPATH` only where the pod spec sets it, merged into that value.
- `NODE_OPTIONS` only where the pod spec sets it and with volume `init`,
  whose init container always leaves a loader (Node.js stops on a missing
  `--require` file).
- `PHP_INI_SCAN_DIR` in every container it selects, in the form that keeps
  PHP's built-in directory; PHP skips a scan directory that is missing. A
  value the image sets is replaced, which is why the webhook's own mode
  (`webhook.mode`) is `opt-in` by default.
- `JAVA_TOOL_OPTIONS` never: the agents are known only on the node.

A variable the pod sets with `valueFrom` is left alone and that language is
skipped. Everything else needs NRI or `shirudo-runc`.

## Choosing containers

One policy, shared by all three (`internal/inject/policy.go`; JSON in
`/etc/shirudo/nri.json`, `webhook.json`, `runc.json`; Helm `policy:`):

- `mode`: `all` (default; the webhook's is `opt-in`, see above), `detect`
  (only languages the image, command or `*_VERSION` variables suggest),
  `opt-in`. A mode, language or key that is not known stops the component,
  which then injects nothing.
- Pod annotation (Docker: container label or annotation)
  `shirudo.dev/inject: "true"|"false"`; `shirudo.dev/languages: "python,node"`;
  `shirudo.dev/exclude-containers: "a,b"`. Docker/OCI: env `SHIRUDO_INJECT=false`.
- `excludeNamespaces` (default `kube-system`, `kube-public`,
  `kube-node-lease`, `cert-manager`, `openshift-*`, and the chart adds the
  release namespace), `includeNamespaces`, `excludeImages` (globs whose `*`
  does not match a `/`). The NRI plugin sees a pod's labels and annotations
  but not its namespace's: a namespace opts out by its name in
  `excludeNamespaces`; the label `shirudo.dev/inject=false` on a namespace
  is read by the webhook alone.
- `skipPrivileged`, `skipHostNetwork` (default true). The NRI API has no
  privileged flag: the plugin counts the host devices a privileged container
  is given. A host-network pod is recognised by having no pod IP on
  containerd from 2.1 and CRI-O from 1.32, by a sandbox without a network
  namespace on an older containerd, and not at all on an older CRI-O and on
  Docker, whose NRI passes neither; the plugin logs which at start. Use the
  label there.

A changed container carries `shirudo.dev/injected=<langs>` (pod annotation
from the webhook, container annotation from NRI on containerd/CRI-O,
`dev.shirudo.injected` in the OCI spec from `shirudo-runc`).

## Kubernetes

    kubectl create ns shirudo-system
    kubectl label ns shirudo-system pod-security.kubernetes.io/enforce=privileged
    helm install shirudo deploy/helm/shirudo -n shirudo-system

The chart (`deploy/helm/shirudo/values.yaml` documents each value):

- `nri`: DaemonSet, root but no capabilities and no privilege, talking to
  `/var/run/nri/nri.sock` and reading `/run/shirudo-runtime`, with a
  ServiceAccount of its own and no API token. On an SELinux
  host shirudo gives `/run/shirudo-runtime` the type `lib_t`, which every
  container reads and maps executable: mount it without `:z` or `:Z`.
- `webhook`: Deployment under the restricted standard, `failurePolicy:
  Ignore`, `reinvocationPolicy: IfNeeded`. TLS from cert-manager
  (`certManager.enabled`, own Issuer or a given `issuerRef`) or a self-signed
  CA the first replica stores in the Secret `<release>-webhook-tls` and
  keeps in the `caBundle`, putting it back within a minute when a GitOps
  sync applies the chart without it. The Secret is not part of the release:
  delete it after an uninstall. Volume mode `auto` (default): `csi` when
  `csi.enabled`, else `init` when `webhook.initImage` is set; the chart
  refuses `auto` with neither. `hostPath` is used only when named, and only
  in a namespace whose Pod Security label (read at each admission, RBAC
  `get` on namespaces) is `privileged`; Kyverno, Gatekeeper and OpenShift's
  SCCs, which the webhook does not see, may still refuse such a pod, and
  the chart refuses `hostPath` with `openshift.enabled`. Pods for Windows
  nodes are left alone.
- `csi`: `CSIDriver` `runtime.shirudo.dev` (ephemeral only) and a privileged
  node DaemonSet with the node-driver-registrar. With `openshift.enabled`
  the driver carries `security.openshift.io/csi-ephemeral-volume-profile:
  restricted`. On a node without `/run/shirudo-runtime` it publishes an empty
  directory, so the pod starts. A pod with the volume waits for the driver
  on its node (ContainerCreating while it is not running), as an `init` pod
  waits for its bundle image. To uninstall: turn the webhook off, restart
  the workloads it changed, then remove the driver.
- `node.install`: optional hostPID DaemonSet whose privileged init
  container installs the shirudo tarball on the host through `nsenter`
  (`files/node-install.sh`): only a tarball with the SHA-256 given in
  `node.install.sha256`, unpacked into a new directory under the root-only
  `/var/lib/shirudo-node-install`, without a glob; a failed step, `bpm key
  add` included, fails the pod. It installs once per tarball and
  certificate, then runs `shirudo init`. Where nodes are built by
  configuration management, install the deb/rpm there instead. `agent`
  runs shirudo-agent (`run`, policy at `/etc/shirudo/policy.toml`, the
  registry's data keys at `/etc/shirudo/data-keys.pem`, its state in the
  host's `/var/lib/shirudo-agent`) in the same DaemonSet, after the
  install; `agent.image`, `agent.policy` and `agent.dataKeys` are
  required.
- `openshift.enabled`: one SCC per node DaemonSet, with what it needs.
- `kyverno.policyException`: a `PolicyException` for the node DaemonSets
  against the Pod Security policies of kyverno/policies. Gatekeeper has no
  exception object: label the namespace `admission.gatekeeper.sh/ignore=true`
  and run Gatekeeper with `--exempt-namespace=shirudo-system`, or list the
  namespace in each constraint's `spec.match.excludedNamespaces`.

containerd fails a container when two NRI plugins set the same variable:
do not run another plugin that sets `PYTHONPATH`, `NODE_OPTIONS`,
`PHP_INI_SCAN_DIR` or `JAVA_TOOL_OPTIONS` beside this one.

Pre-installed instead of a DaemonSet (no daemon of shirudo's own; the
runtime starts it): copy `shirudo-nri` to `/opt/nri/plugins/10-shirudo`
(containerd; `plugin_path`) and restart the runtime.

Where hostPath is forbidden (Pod Security baseline and restricted, OpenShift
`restricted-v2`, GKE Autopilot): NRI is below the pod spec and not affected;
the webhook uses the CSI volume, or `init` where no node component may run.
An image volume (`volumes[].image`, on by default from Kubernetes 1.35) is
not on the restricted list, so it is no way around it.

The runtime bundle image for `init` (`runtime-image/`) is a copy of a node's
`/run/shirudo-runtime`: its files are not verified by shirudo once copied;
sign the image and admit it by digest.

## Docker

Docker >= 29.2, NRI (experimental in Docker):

    # /etc/docker/daemon.json
    { "nri-opts": { "enable": true } }
    install -m 0755 shirudo-nri /usr/libexec/docker/nri-plugins/10-shirudo
    systemctl restart docker

Docker refuses an adjustment it does not support and then fails the
container: it takes no annotation and no bind option but `ro`; the plugin
sends neither to Docker. With containerd's NRI on the same host
(`/var/run/nri/nri.sock` is the default of both), give one of them another
`socket-path`.

Older Docker: register `shirudo-runc` (`deploy/docker/install-runc-wrapper.sh`):

    # /etc/docker/daemon.json
    { "runtimes": { "shirudo": { "path": "/usr/local/bin/shirudo-runc" } },
      "default-runtime": "shirudo" }

It changes `config.json` on `create`/`run` and the process on `exec` of a
container it changed, finds runc on the usual paths (or `"runtime"` in
`/etc/shirudo/runc.json`), never itself, and on any error runs runc with
everything unchanged; it logs to `/var/log/shirudo-runc.log`. Changing
`default-runtime` restarts dockerd (containers too, unless `live-restore`).
Without either, per container:

    docker run -v /run/shirudo-runtime:/run/shirudo-runtime:ro --env-file /run/shirudo-runtime/env ...

## Build and test

    make -C deploy test          # go vet + unit tests
    make -C deploy               # bin/shirudo-{nri,webhook,csi,runc}, static
    make -C deploy image         # one image for nri, webhook, csi
    helm lint deploy/helm/shirudo
