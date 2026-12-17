// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

// Container identity: docker's
// config.v2.json and repositories.json, containerd/k3s/microk8s task
// config.json (CRI annotations), /var/log/pods. Read through the host
// root in the worker: docker writes these files, but their contents
// (labels, names, annotations) come from whoever started the container.

import (
	"encoding/json"
	"strings"
)

var containerdTasks = []string{"/run/containerd/io.containerd.runtime.v2.task", "/run/k3s/containerd/io.containerd.runtime.v2.task",
	"/var/snap/microk8s/common/run/containerd/io.containerd.runtime.v2.task"}

func (w *worker) jsonObj(path string) (map[string]json.RawMessage, bool) {
	b, ok := w.h.ReadJSON(w.hostRoot, path, 64<<20)
	if !ok {
		return nil, false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil || len(m) == 0 {
		return nil, false
	}
	return m, true
}

func jstr(m map[string]json.RawMessage, k string) string {
	var s string
	if raw, ok := m[k]; ok {
		json.Unmarshal(raw, &s)
	}
	return s
}

func jobj(m map[string]json.RawMessage, k string) map[string]json.RawMessage {
	var o map[string]json.RawMessage
	if raw, ok := m[k]; ok {
		json.Unmarshal(raw, &o)
	}
	return o
}

func (w *worker) dockerRepoDigests() map[string][]string {
	if w.repoDig != nil {
		return w.repoDig
	}
	w.repoDig = map[string][]string{}
	for _, drv := range []string{"overlay2", "overlay", "btrfs", "zfs", "vfs"} {
		b, ok := w.h.ReadJSON(w.hostRoot, "/var/lib/docker/image/"+drv+"/repositories.json", 64<<20)
		if !ok {
			continue
		}
		var d struct {
			Repositories map[string]json.RawMessage
		}
		if json.Unmarshal(b, &d) != nil {
			continue
		}
		for _, raw := range d.Repositories {
			refs, ok := orderedStrMap(raw)
			if !ok {
				continue
			}
			for _, kv := range refs {
				if strings.Contains(kv[0], "@sha256:") {
					w.repoDig[kv[1]] = append(w.repoDig[kv[1]], kv[0])
				}
			}
		}
	}
	return w.repoDig
}

// orderedStrMap decodes a JSON object of strings in file order.
func orderedStrMap(raw json.RawMessage) ([][2]string, bool) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	var out [][2]string
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return out, false
		}
		k, _ := t.(string)
		var v string
		var any json.RawMessage
		if err := dec.Decode(&any); err != nil {
			return out, false
		}
		if json.Unmarshal(any, &v) == nil {
			out = append(out, [2]string{k, v})
		}
	}
	return out, true
}

func (w *worker) containerMeta(s *scopeMeta) {
	cid := s.id
	if cfg, ok := w.jsonObj("/var/lib/docker/containers/" + cid + "/config.v2.json"); ok {
		s.runtime = "docker"
		s.m["name"] = strings.TrimLeft(jstr(cfg, "Name"), "/")
		conf := jobj(cfg, "Config")
		s.m["image"] = jstr(conf, "Image")
		image := jstr(cfg, "Image")
		s.m["image_id"] = image
		s.m["image_manifest_digest"] = jstr(jobj(cfg, "ImageManifest"), "digest")
		digests := w.dockerRepoDigests()[image]
		if len(digests) == 0 && s.m["image"] != "" && strings.HasPrefix(image, "sha256:") {
			// containerd image store: the image ID is the index/manifest digest.
			if w.hostRoot.IsDir("/var/lib/docker/containers") && !w.hostRoot.IsDir("/var/lib/docker/image") {
				img := s.m["image"]
				repo := strings.SplitN(img, ":", 2)[0]
				if strings.Contains(img, "@") {
					repo = strings.SplitN(img, "@", 2)[0]
				}
				digests = []string{repo + "@" + image}
			}
		}
		s.repoDigests = digests
		labels := jobj(conf, "Labels")
		for _, k := range []string{"io.kubernetes.pod.name", "io.kubernetes.pod.namespace", "io.kubernetes.container.name",
			"com.docker.compose.project", "com.docker.compose.service"} {
			if _, ok := labels[k]; ok {
				s.m[k] = jstr(labels, k)
			}
		}
	}
	// containerd / CRI: the OCI runtime spec carries the CRI annotations.
done:
	for _, tasks := range containerdTasks {
		for _, ns := range []string{"k8s.io", "moby", "default"} {
			spec, ok := w.jsonObj(tasks + "/" + ns + "/" + cid + "/config.json")
			if !ok {
				continue
			}
			ann := jobj(spec, "annotations")
			for _, km := range [][2]string{{"io.kubernetes.cri.image-name", "image"}, {"io.kubernetes.cri.sandbox-name", "io.kubernetes.pod.name"},
				{"io.kubernetes.cri.sandbox-namespace", "io.kubernetes.pod.namespace"},
				{"io.kubernetes.cri.container-name", "io.kubernetes.container.name"},
				{"io.kubernetes.cri.container-type", "k8s_container_type"}} {
				if _, ok := ann[km[0]]; ok {
					if _, have := s.m[km[1]]; !have {
						s.m[km[1]] = jstr(ann, km[0])
					}
				}
			}
			break done
		}
	}
	if s.podUID != "" {
		for _, d := range w.hostRoot.ListDir("/var/log/pods") {
			if strings.HasSuffix(d, "_"+s.podUID) {
				parts := strings.SplitN(d, "_", 3)
				if len(parts) == 3 {
					if _, ok := s.m["io.kubernetes.pod.namespace"]; !ok {
						s.m["io.kubernetes.pod.namespace"] = parts[0]
					}
					if _, ok := s.m["io.kubernetes.pod.name"]; !ok {
						s.m["io.kubernetes.pod.name"] = parts[1]
					}
				}
			}
		}
	}
}
