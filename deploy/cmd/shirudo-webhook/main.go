// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// shirudo-webhook is a mutating admission webhook for clusters whose
// container runtime has no NRI: it adds to each pod a volume holding
// /run/shirudo-runtime, mounted read-only at the same path in each
// container, and the variables that point a runtime at its loader.
// The volume is the same directory through the shirudo-csi driver, an
// emptyDir an init container fills from a runtime bundle image, or,
// where the operator asks for it, the node's directory (hostPath).
//
// It runs in the cluster, not on the node: it sees neither a node's
// /run/shirudo-runtime nor the environment an image gives a container.
// So it sets a variable only where that is safe without either:
//
//   - PHP_INI_SCAN_DIR in every container the policy selects: the
//     value starts with the separator, which makes PHP scan the
//     directory it was built with as well, and PHP skips a scan
//     directory that is missing. A value the image sets is replaced,
//     which is why the webhook's policy is opt-in unless the operator
//     names another mode.
//   - PYTHONPATH only where the pod spec sets it, merged into that
//     value: no form of it keeps a value the image sets. Python skips
//     an entry that is missing.
//   - NODE_OPTIONS only where the pod spec sets it and only with the
//     "init" volume, whose init container leaves a loader in the
//     volume whatever the bundle holds: Node.js stops when the file is
//     missing, and no node says here whether it has it.
//   - JAVA_TOOL_OPTIONS never: the agents are only known on the node.
//
// What it leaves out reaches a container on the node, where the files
// and the whole environment are seen: the NRI plugin or shirudo-runc.
//
// The webhook is registered with failurePolicy Ignore: when it is down
// pods are admitted unchanged. Every error here admits the pod
// unchanged too.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/conformal-co/shirudo-agent/deploy/internal/inject"
	"github.com/conformal-co/shirudo-agent/deploy/internal/kube"
)

const volumeName = "shirudo-runtime"

// --- minimal admission and pod types --------------------------------

type admissionReview struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Request    *admissionRequest  `json:"request,omitempty"`
	Response   *admissionResponse `json:"response,omitempty"`
}

type admissionRequest struct {
	UID       string          `json:"uid"`
	Namespace string          `json:"namespace"`
	Operation string          `json:"operation"`
	Object    json.RawMessage `json:"object"`
}

type admissionResponse struct {
	UID       string   `json:"uid"`
	Allowed   bool     `json:"allowed"`
	PatchType string   `json:"patchType,omitempty"`
	Patch     []byte   `json:"patch,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
}

type envVar struct {
	Name      string          `json:"name"`
	Value     string          `json:"value,omitempty"`
	ValueFrom json.RawMessage `json:"valueFrom,omitempty"`
}

type container struct {
	Name         string   `json:"name"`
	Image        string   `json:"image"`
	Command      []string `json:"command"`
	Args         []string `json:"args"`
	Env          []envVar `json:"env"`
	VolumeMounts []struct {
		MountPath string `json:"mountPath"`
	} `json:"volumeMounts"`
	SecurityContext *struct {
		Privileged *bool `json:"privileged"`
	} `json:"securityContext"`
}

type pod struct {
	Metadata struct {
		Name         string            `json:"name"`
		GenerateName string            `json:"generateName"`
		Namespace    string            `json:"namespace"`
		Labels       map[string]string `json:"labels"`
		Annotations  map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		HostNetwork  bool              `json:"hostNetwork"`
		NodeSelector map[string]string `json:"nodeSelector"`
		OS           *struct {
			Name string `json:"name"`
		} `json:"os"`
		Containers     []container `json:"containers"`
		InitContainers []container `json:"initContainers"`
		Volumes        []struct {
			Name string `json:"name"`
		} `json:"volumes"`
	} `json:"spec"`
}

// --- mutation --------------------------------------------------------

// webhookConfig is /etc/shirudo/webhook.json: the shared policy plus
// how the files reach the pod.
type webhookConfig struct {
	inject.Config
	// "csi":      the node's directory through the shirudo-csi driver
	//             (allowed under the restricted Pod Security Standard);
	// "init":     an init container copies a runtime bundle image into
	//             an emptyDir (no node component; files frozen at pod
	//             start);
	// "auto":     csi if CSIDriver is set, else init if InitImage is
	//             set, else no pod is changed;
	// "hostPath": the node's directory. Pod Security refuses it from
	//             baseline up, OpenShift's restricted SCCs and the usual
	//             Kyverno and Gatekeeper policies refuse it too, and the
	//             webhook only sees the first of these: never chosen by
	//             "auto".
	Volume string `json:"volume"`
	// The CSI driver's name when shirudo-csi is installed.
	CSIDriver string `json:"csiDriver,omitempty"`
	// The runtime bundle image for "init": /shirudo-runtime holds a copy
	// of a node's /run/shirudo-runtime, and the image has /bin/sh, cp,
	// find and chmod.
	InitImage string `json:"initImage,omitempty"`
	// The languages the bundle image has loaders for.
	InitLanguages []string `json:"initLanguages,omitempty"`
	// For "hostPath": the Pod Security level of a namespace without an
	// enforce label (the API server's AdmissionConfiguration default;
	// Kubernetes' own default is "privileged").
	DefaultPSALevel string `json:"defaultPodSecurityLevel,omitempty"`
}

// defaultConfig is the policy without a file: opt-in, unlike the NRI
// plugin's. A pod the webhook changes may lose a PHP_INI_SCAN_DIR its
// image sets, which only the pod's owner can vouch is not there.
func defaultConfig() webhookConfig {
	c := webhookConfig{Config: inject.Defaults(), Volume: "auto"}
	c.Mode = "opt-in"
	return c
}

// Validate refuses a configuration whose volume mode cannot work.
func (c *webhookConfig) Validate() error {
	if err := c.Config.Validate(); err != nil {
		return err
	}
	switch c.Volume {
	case "auto", "hostPath":
	case "csi":
		if c.CSIDriver == "" {
			return errors.New(`volume "csi" needs csiDriver`)
		}
	case "init":
		if c.InitImage == "" {
			return errors.New(`volume "init" needs initImage`)
		}
	default:
		return fmt.Errorf("volume %q: want auto, csi, init or hostPath", c.Volume)
	}
	switch c.DefaultPSALevel {
	case "", "privileged", "baseline", "restricted":
	default:
		return fmt.Errorf("defaultPodSecurityLevel %q: want privileged, baseline or restricted", c.DefaultPSALevel)
	}
	for _, l := range c.InitLanguages {
		if _, ok := inject.Static(l); !ok {
			return fmt.Errorf("initLanguages: the webhook has no variable for %q", l)
		}
	}
	return nil
}

const psaLabel = "pod-security.kubernetes.io/enforce"

type server struct {
	cfg webhookConfig
	// enforce reads a namespace's Pod Security enforce label ("" when it
	// has none); nil outside a cluster. Only "hostPath" asks.
	enforce func(ns string) (string, error)
}

// enforceLevel reads the label from the API server at each admission:
// a level kept from an earlier listing may be the one a namespace had
// before it was labelled, and the pod would then be refused for the
// volume added here.
func enforceLevel(kc *kube.Client) func(string) (string, error) {
	return func(ns string) (string, error) {
		var n struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		err := kc.Do(ctx, http.MethodGet, "/api/v1/namespaces/"+url.PathEscape(ns), "", nil, &n)
		return n.Metadata.Labels[psaLabel], err
	}
}

// volumeMode picks how the files reach a pod in namespace ns, "" for
// not at all.
func (s *server) volumeMode(ns string) string {
	switch s.cfg.Volume {
	case "csi", "init":
		return s.cfg.Volume
	case "hostPath":
		if s.enforce == nil {
			return ""
		}
		level, err := s.enforce(ns)
		if err != nil {
			log.Printf("namespace %s: %v; its pods are admitted unchanged", ns, err)
			return ""
		}
		if level == "" {
			level = s.cfg.DefaultPSALevel
		}
		if level != "" && level != "privileged" {
			// The pod would be refused: admit it unchanged instead.
			return ""
		}
		return "hostPath"
	}
	switch {
	case s.cfg.CSIDriver != "":
		return "csi"
	case s.cfg.InitImage != "":
		return "init"
	}
	return ""
}

type patchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

func esc(s string) string { return strings.NewReplacer("~", "~0", "/", "~1").Replace(s) }

func privileged(c *container) bool {
	return c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged
}

// windows reports whether the pod asks for a Windows node, where
// neither the volume nor the path exists.
func windows(p *pod) bool {
	return (p.Spec.OS != nil && p.Spec.OS.Name == "windows") || p.Spec.NodeSelector["kubernetes.io/os"] == "windows"
}

// settable reports whether the webhook may set v in a container under
// volume mode: had says whether the pod spec sets the variable.
func (s *server) settable(v inject.Var, mode string, had bool) bool {
	if !had && !v.KeepsDefault() {
		// The image may set it, and the pod's value would replace that.
		return false
	}
	if mode == "init" {
		// The bundle has its loaders whatever node the pod lands on, and
		// the init container leaves a Node.js loader in any case.
		for _, l := range s.cfg.InitLanguages {
			if l == v.Lang {
				return true
			}
		}
		return false
	}
	// The node's directory: the loader may not be there.
	return v.Optional()
}

// containerOps returns the patch for one container at base and the
// languages it holds afterwards; needVolume says a mount was added.
func (s *server) containerOps(p *pod, c *container, base, mode string) (ops []patchOp, langs []string, needVolume bool) {
	w := &inject.Workload{
		Namespace: p.Metadata.Namespace, Container: c.Name,
		Labels: p.Metadata.Labels, Annotations: p.Metadata.Annotations,
		Image: c.Image, Args: append(append([]string{}, c.Command...), c.Args...),
		Privileged: privileged(c), HostNetwork: p.Spec.HostNetwork,
	}
	idx := map[string]int{}
	for j, e := range c.Env {
		idx[e.Name] = j
		w.Env = append(w.Env, e.Name+"="+e.Value)
	}
	d := s.cfg.Decide(w)
	var envOps []patchOp
	for _, l := range inject.Langs {
		v, ok := inject.Static(l)
		if !ok || !d.Langs[l] {
			continue
		}
		j, had := idx[v.Key]
		// A valueFrom cannot be merged here: that language is skipped.
		if (had && len(c.Env[j].ValueFrom) > 0) || !s.settable(v, mode, had) {
			continue
		}
		langs = append(langs, v.Lang)
		if !had {
			envOps = append(envOps, patchOp{"add", base + "/env/-", map[string]any{"name": v.Key, "value": v.Value}})
		} else if nv := inject.Merge(v, c.Env[j].Value, true); nv != c.Env[j].Value {
			// "add" and not "replace": the API server leaves an empty
			// value out of the object, and "replace" needs the member.
			envOps = append(envOps, patchOp{"add", fmt.Sprintf("%s/env/%d/value", base, j), nv})
		}
	}
	if len(langs) == 0 {
		return nil, nil, false
	}
	mounted := false
	for _, m := range c.VolumeMounts {
		mounted = mounted || strings.TrimRight(m.MountPath, "/") == inject.RuntimeDir
	}
	if !mounted {
		vm := map[string]any{"name": volumeName, "mountPath": inject.RuntimeDir, "readOnly": true}
		if mode == "hostPath" {
			// A tmpfs shirudo mounts on the node's directory later
			// reaches the container too.
			vm["mountPropagation"] = "HostToContainer"
		}
		if c.VolumeMounts == nil {
			ops = append(ops, patchOp{"add", base + "/volumeMounts", []any{vm}})
		} else {
			ops = append(ops, patchOp{"add", base + "/volumeMounts/-", vm})
		}
	}
	if c.Env == nil && len(envOps) > 0 {
		ops = append(ops, patchOp{"add", base + "/env", []any{}})
	}
	return append(ops, envOps...), langs, !mounted
}

// mutate returns the JSON patch for a pod, nil for none.
func (s *server) mutate(p *pod, ns string) ([]patchOp, []string) {
	if p.Metadata.Namespace == "" {
		p.Metadata.Namespace = ns
	}
	if windows(p) {
		return nil, nil
	}
	mode := s.volumeMode(p.Metadata.Namespace)
	if mode == "" {
		return nil, nil
	}
	var ops []patchOp
	var injected []string
	addVolume := false
	for _, set := range []struct {
		field string
		list  []container
	}{{"containers", p.Spec.Containers}, {"initContainers", p.Spec.InitContainers}} {
		for i := range set.list {
			c := &set.list[i]
			cops, langs, vol := s.containerOps(p, c, fmt.Sprintf("/spec/%s/%d", set.field, i), mode)
			if len(langs) == 0 {
				continue
			}
			ops = append(ops, cops...)
			addVolume = addVolume || vol
			injected = append(injected, c.Name+"="+strings.Join(langs, "+"))
		}
	}
	if len(ops) == 0 {
		// Nothing selected, or a second call for a pod already done.
		return nil, nil
	}
	has := false
	for _, v := range p.Spec.Volumes {
		has = has || v.Name == volumeName
	}
	if addVolume && !has {
		vol := map[string]any{"name": volumeName}
		switch mode {
		case "hostPath":
			vol["hostPath"] = map[string]any{"path": inject.RuntimeDir, "type": "DirectoryOrCreate"}
		case "csi":
			vol["csi"] = map[string]any{"driver": s.cfg.CSIDriver, "readOnly": true}
		case "init":
			vol["emptyDir"] = map[string]any{}
		}
		if p.Spec.Volumes == nil {
			ops = append(ops, patchOp{"add", "/spec/volumes", []any{vol}})
		} else {
			ops = append(ops, patchOp{"add", "/spec/volumes/-", vol})
		}
		if mode == "init" {
			ops = append(ops, s.initContainer(p))
		}
	}
	if p.Metadata.Annotations == nil {
		ops = append(ops, patchOp{"add", "/metadata/annotations", map[string]string{}})
	}
	ops = append(ops, patchOp{"add", "/metadata/annotations/" + esc(inject.KeyInjected), strings.Join(injected, ",")})
	return ops, injected
}

// The init container never fails and always leaves a Node.js loader: a
// bundle that cannot be copied, or one without the loader, gives a pod
// that starts unpatched, where a NODE_OPTIONS naming a missing file
// would stop it. An empty loader is a module that does nothing.
const initScript = `d=` + inject.RuntimeDir + `
cp -R /shirudo-runtime/. "$d"/ || {
	echo "shirudo: copying the runtime bundle failed; the pod starts unpatched" >&2
	find "$d" -mindepth 1 -delete
}
mkdir -p "$d/node" && { [ -s "` + inject.NodeLoader + `" ] || : >"` + inject.NodeLoader + `"; }
chmod -R a+rX "$d"
exit 0
`

// initContainer copies the bundle into the emptyDir before every other
// init container, under the restricted Pod Security Standard. It sets
// no user: the image's is numeric, which runAsNonRoot accepts, and
// OpenShift's restricted SCCs refuse a UID outside the namespace's
// range and assign one themselves.
func (s *server) initContainer(p *pod) patchOp {
	ic := map[string]any{
		"name":         "shirudo-runtime",
		"image":        s.cfg.InitImage,
		"command":      []string{"/bin/sh", "-c", initScript},
		"volumeMounts": []any{map[string]any{"name": volumeName, "mountPath": inject.RuntimeDir}},
		"resources": map[string]any{
			"requests": map[string]string{"cpu": "10m", "memory": "16Mi"},
			"limits":   map[string]string{"cpu": "200m", "memory": "64Mi"},
		},
		"securityContext": map[string]any{
			"allowPrivilegeEscalation": false, "runAsNonRoot": true,
			"readOnlyRootFilesystem": true, "capabilities": map[string]any{"drop": []string{"ALL"}},
			"seccompProfile": map[string]string{"type": "RuntimeDefault"},
		},
	}
	if p.Spec.InitContainers == nil {
		return patchOp{"add", "/spec/initContainers", []any{ic}}
	}
	return patchOp{"add", "/spec/initContainers/0", ic}
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	var rev admissionReview
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err == nil {
		err = json.Unmarshal(body, &rev)
	}
	if err != nil || rev.Request == nil {
		http.Error(w, "bad AdmissionReview", http.StatusBadRequest)
		return
	}
	resp := &admissionResponse{UID: rev.Request.UID, Allowed: true}
	func() {
		defer func() {
			if x := recover(); x != nil {
				log.Printf("panic %v; pod admitted unchanged", x)
				resp = &admissionResponse{UID: rev.Request.UID, Allowed: true}
			}
		}()
		var p pod
		if err := json.Unmarshal(rev.Request.Object, &p); err != nil {
			log.Printf("decoding pod: %v; admitted unchanged", err)
			return
		}
		ops, injected := s.mutate(&p, rev.Request.Namespace)
		name := p.Metadata.Name
		if name == "" {
			name = p.Metadata.GenerateName + "*"
		}
		if ops == nil {
			return
		}
		patch, err := json.Marshal(ops)
		if err != nil {
			return
		}
		resp.PatchType = "JSONPatch"
		resp.Patch = patch
		sort.Strings(injected)
		log.Printf("%s/%s: injected %s", rev.Request.Namespace, name, strings.Join(injected, ","))
	}()
	out, _ := json.Marshal(admissionReview{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview", Response: resp})
	w.Header().Set("Content-Type", "application/json")
	w.Write(out)
}

// certReloader serves the newest certificate on disk, so that
// cert-manager's renewals take effect without a restart.
type certReloader struct {
	cert, key string
	mu        sync.Mutex
	c         *tls.Certificate
	mtime     time.Time
}

func (cr *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cr.mu.Lock()
	defer cr.mu.Unlock()
	fi, err := os.Stat(cr.cert)
	if err == nil && (cr.c == nil || fi.ModTime().After(cr.mtime)) {
		c, err := tls.LoadX509KeyPair(cr.cert, cr.key)
		if err == nil {
			cr.c, cr.mtime = &c, fi.ModTime()
		} else if cr.c == nil {
			return nil, err
		}
	}
	if cr.c == nil {
		return nil, fmt.Errorf("no certificate: %v", err)
	}
	return cr.c, nil
}

func main() {
	var (
		addr        = flag.String("listen", ":8443", "HTTPS listen address")
		certFile    = flag.String("tls-cert", "/tls/tls.crt", "certificate")
		keyFile     = flag.String("tls-key", "/tls/tls.key", "key")
		cfgFile     = flag.String("config", "/etc/shirudo/webhook.json", "policy file (JSON); missing: defaults")
		bootstrap   = flag.Bool("self-signed", false, "generate a self-signed certificate and keep it in the MutatingWebhookConfiguration (no cert-manager)")
		webhookName = flag.String("webhook-config", "shirudo-webhook", "MutatingWebhookConfiguration to patch with -self-signed")
		svcName     = flag.String("service", "shirudo-webhook", "Service name, for the certificate's DNS names")
	)
	flag.Parse()
	log.SetFlags(0)
	log.SetPrefix("shirudo-webhook: ")
	cfg := defaultConfig()
	if err := inject.ReadConfig(*cfgFile, &cfg); err != nil {
		// Not serving is injecting nothing: the registration ignores a
		// webhook that does not answer.
		log.Fatalf("config %s: %v", *cfgFile, err)
	}
	s := &server{cfg: cfg}
	if cfg.Volume == "auto" && cfg.CSIDriver == "" && cfg.InitImage == "" {
		log.Printf("volume auto with neither csiDriver nor initImage: no pod is changed")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	kc, err := kube.InCluster()
	if err != nil && (*bootstrap || cfg.Volume == "hostPath") {
		log.Fatal(err)
	}
	if kc != nil {
		s.enforce = enforceLevel(kc)
	}
	if *bootstrap {
		var ca []byte
		*certFile, *keyFile, ca, err = selfSigned(ctx, kc, *svcName, os.Getenv("POD_NAMESPACE"))
		if err == nil {
			err = setCABundle(ctx, kc, *webhookName, ca)
		}
		if err != nil {
			log.Fatalf("self-signed bootstrap: %v", err)
		}
		go keepCABundle(ctx, kc, *webhookName, ca, time.Minute)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/mutate", s.handle)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	cr := &certReloader{cert: *certFile, key: *keyFile}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{GetCertificate: cr.get, MinVersion: tls.VersionTLS12},
	}
	go func() {
		<-ctx.Done()
		sctx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		srv.Shutdown(sctx)
	}()
	log.Printf("listening on %s", *addr)
	if err := srv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
