// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package inject

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
)

// Annotation and label keys a workload uses to opt in or out.
const (
	// "true" injects even in opt-in mode or an excluded namespace;
	// "false" never injects. On the pod (Kubernetes) or as a container
	// label/annotation (Docker: --label).
	KeyInject = "shirudo.dev/inject"
	// Comma-separated languages to inject, a subset of what is loaded.
	KeyLangs = "shirudo.dev/languages"
	// Comma-separated container names never to inject.
	KeyExclude = "shirudo.dev/exclude-containers"
	// Set by the integration on what it changed, for audit.
	KeyInjected = "shirudo.dev/injected"
	// Docker and plain OCI: an env var a container sets to opt out.
	EnvOptOut = "SHIRUDO_INJECT"
)

// Config is the policy every integration reads, from a JSON file or
// flags. The zero value is not the default; use Defaults.
type Config struct {
	// "all": every eligible container gets every loaded language.
	// "detect": only the languages the container's image or command
	//           looks like (python, node, ...); nothing if none.
	// "opt-in": only pods/containers with shirudo.dev/inject=true.
	Mode string `json:"mode"`
	// Languages to inject at all; empty means every loaded one.
	Languages []string `json:"languages,omitempty"`
	// Namespaces never injected unless the pod opts in.
	ExcludeNamespaces []string `json:"excludeNamespaces,omitempty"`
	// If non-empty, only these namespaces are injected (glob patterns).
	IncludeNamespaces []string `json:"includeNamespaces,omitempty"`
	// Skip privileged and host-network containers unless they opt in.
	SkipPrivileged  bool `json:"skipPrivileged"`
	SkipHostNetwork bool `json:"skipHostNetwork"`
	// Image references never injected (glob; a "*" does not match a
	// "/": "registry.example/team/*").
	ExcludeImages []string `json:"excludeImages,omitempty"`
	// Host root under which /run is read (DaemonSet: /host).
	HostRoot string `json:"hostRoot,omitempty"`
}

// Defaults is the policy a fresh install runs with.
func Defaults() Config {
	return Config{
		Mode:              "all",
		ExcludeNamespaces: []string{"kube-system", "kube-public", "kube-node-lease", "shirudo-system", "cert-manager", "openshift-*"},
		SkipPrivileged:    true,
		SkipHostNetwork:   true,
	}
}

// Validate refuses a policy that would not do what it says: a mode or
// a language this package does not know, which Decide would otherwise
// take for "all" or for no language, and a pattern that matches
// nothing.
func (c *Config) Validate() error {
	switch c.Mode {
	case "all", "detect", "opt-in":
	default:
		return fmt.Errorf("mode %q: want all, detect or opt-in", c.Mode)
	}
	for _, l := range c.Languages {
		if langIdx(l) == len(Langs) {
			return fmt.Errorf("languages: %q is not one of %s", l, strings.Join(Langs, ", "))
		}
	}
	for _, pats := range [][]string{c.ExcludeNamespaces, c.IncludeNamespaces, c.ExcludeImages} {
		for _, p := range pats {
			if _, err := path.Match(p, ""); err != nil {
				return fmt.Errorf("pattern %q: %w", p, err)
			}
		}
	}
	return nil
}

// ReadConfig reads the JSON file over what c holds and validates the
// result. A missing file leaves c as it is. A key c does not have is an
// error, as a mistyped key would silently leave its default in place.
// A caller that gets an error injects nothing.
func ReadConfig(file string, c interface{ Validate() error }) error {
	data, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		d := json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		if err := d.Decode(c); err != nil {
			return err
		}
		if d.More() {
			return errors.New("data after the JSON object")
		}
	}
	return c.Validate()
}

// LoadConfig reads a JSON policy over the defaults. A missing file
// gives the defaults.
func LoadConfig(file string) (Config, error) {
	c := Defaults()
	return c, ReadConfig(file, &c)
}

// Workload is what an integration knows of the container about to be
// created.
type Workload struct {
	Namespace   string // "" outside Kubernetes
	Container   string
	Labels      map[string]string // pod labels (k8s) or container labels
	Annotations map[string]string
	Image       string
	Args        []string
	Env         []string
	Privileged  bool
	HostNetwork bool
}

// Decision is the policy's answer: the languages to inject (nil: none)
// and why, for the log.
type Decision struct {
	Langs  map[string]bool
	Reason string
}

func glob(pats []string, s string) bool {
	for _, p := range pats {
		if ok, _ := path.Match(p, s); ok {
			return true
		}
	}
	return false
}

func csv(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			m[f] = true
		}
	}
	return m
}

func (w *Workload) meta(k string) (string, bool) {
	if v, ok := w.Annotations[k]; ok {
		return v, true
	}
	v, ok := w.Labels[k]
	return v, ok
}

// Decide applies the policy to a workload.
func (c *Config) Decide(w *Workload) Decision {
	optIn, hasOpt := w.meta(KeyInject)
	optIn = strings.ToLower(optIn)
	for _, e := range w.Env {
		if v, ok := strings.CutPrefix(e, EnvOptOut+"="); ok {
			optIn, hasOpt = strings.ToLower(v), true
		}
	}
	forced := hasOpt && (optIn == "true" || optIn == "1" || optIn == "yes")
	if hasOpt && (optIn == "false" || optIn == "0" || optIn == "no") {
		return Decision{Reason: "opted out"}
	}
	if ex, ok := w.meta(KeyExclude); ok && csv(ex)[w.Container] {
		return Decision{Reason: "container excluded"}
	}
	if !forced {
		switch {
		case c.Mode == "opt-in":
			return Decision{Reason: "mode opt-in, no " + KeyInject + "=true"}
		case w.Namespace != "" && glob(c.ExcludeNamespaces, w.Namespace):
			return Decision{Reason: "namespace excluded"}
		case w.Namespace != "" && len(c.IncludeNamespaces) > 0 && !glob(c.IncludeNamespaces, w.Namespace):
			return Decision{Reason: "namespace not included"}
		case c.SkipPrivileged && w.Privileged:
			return Decision{Reason: "privileged"}
		case c.SkipHostNetwork && w.HostNetwork:
			return Decision{Reason: "host network"}
		case w.Image != "" && glob(c.ExcludeImages, w.Image):
			return Decision{Reason: "image excluded"}
		}
	}
	langs := map[string]bool{}
	for _, l := range Langs {
		langs[l] = true
	}
	if len(c.Languages) > 0 {
		langs = map[string]bool{}
		for _, l := range c.Languages {
			langs[l] = true
		}
	}
	if want, ok := w.meta(KeyLangs); ok {
		w := csv(want)
		for l := range langs {
			langs[l] = langs[l] && w[l]
		}
	}
	if c.Mode == "detect" && !forced {
		d := Detect(w)
		for l := range langs {
			langs[l] = langs[l] && d[l]
		}
	}
	for l, ok := range langs {
		if !ok {
			delete(langs, l)
		}
	}
	if len(langs) == 0 {
		return Decision{Reason: "no language selected"}
	}
	return Decision{Langs: langs, Reason: "selected"}
}

// Detect guesses the runtimes a container runs from its command, its
// image name and the version variables the official images set. It
// errs on the side of injecting: a variable a runtime never reads costs
// nothing.
func Detect(w *Workload) map[string]bool {
	d := map[string]bool{}
	words := []string{strings.ToLower(w.Image)}
	for i, a := range w.Args {
		if i > 2 {
			break
		}
		words = append(words, strings.ToLower(path.Base(a)))
	}
	hints := map[string][]string{
		"python": {"python", "gunicorn", "uvicorn", "celery", "django", "flask", "pip"},
		"node":   {"node", "npm", "yarn", "pnpm", "next"},
		"php":    {"php", "wordpress", "drupal", "laravel", "composer", "nextcloud"},
		"java":   {"java", "jdk", "jre", "openjdk", "temurin", "tomcat", "jetty", "spring", "corretto"},
	}
	for l, hs := range hints {
		for _, h := range hs {
			for _, wd := range words {
				if strings.Contains(wd, h) {
					d[l] = true
				}
			}
		}
	}
	envHints := map[string]string{
		"PYTHON_VERSION=": "python", "NODE_VERSION=": "node", "PHP_VERSION=": "php",
		"JAVA_VERSION=": "java", "JAVA_HOME=": "java",
	}
	for _, e := range w.Env {
		for p, l := range envHints {
			if strings.HasPrefix(e, p) {
				d[l] = true
			}
		}
	}
	return d
}
