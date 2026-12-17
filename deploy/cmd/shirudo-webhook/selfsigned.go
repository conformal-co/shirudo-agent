// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/conformal-co/shirudo-agent/deploy/internal/kube"
)

// selfSigned is the bootstrap for clusters without cert-manager: the
// first replica makes a CA and a serving certificate and stores them in
// the Secret <service>-tls (create fails for the others, which read
// it). It returns the paths of the certificate and key it wrote, and
// the CA for the webhook configuration's caBundle.
func selfSigned(ctx context.Context, c *kube.Client, svc, ns string) (string, string, []byte, error) {
	if ns == "" {
		return "", "", nil, fmt.Errorf("POD_NAMESPACE unset")
	}
	secrets := "/api/v1/namespaces/" + url.PathEscape(ns) + "/secrets"
	secret := svc + "-tls"
	spath := secrets + "/" + url.PathEscape(secret)
	var sec struct {
		Data map[string][]byte `json:"data"`
	}
	err := c.Do(ctx, http.MethodGet, spath, "", nil, &sec)
	if kube.IsStatus(err, http.StatusNotFound) {
		ca, crt, key, gerr := generate(svc, ns)
		if gerr != nil {
			return "", "", nil, gerr
		}
		body, _ := json.Marshal(map[string]any{
			"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls",
			"metadata": map[string]any{"name": secret, "namespace": ns, "labels": map[string]string{"app.kubernetes.io/name": "shirudo"}},
			"data":     map[string][]byte{"ca.crt": ca, "tls.crt": crt, "tls.key": key},
		})
		err = c.Do(ctx, http.MethodPost, secrets, "application/json", body, nil)
		if kube.IsStatus(err, http.StatusConflict) {
			err = nil
		}
		if err == nil {
			err = c.Do(ctx, http.MethodGet, spath, "", nil, &sec)
		}
	}
	if err != nil {
		return "", "", nil, err
	}
	dir, err := os.MkdirTemp("", "shirudo-tls")
	if err != nil {
		return "", "", nil, err
	}
	cp, kp := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(cp, sec.Data["tls.crt"], 0o600); err != nil {
		return "", "", nil, err
	}
	if err := os.WriteFile(kp, sec.Data["tls.key"], 0o600); err != nil {
		return "", "", nil, err
	}
	return cp, kp, sec.Data["ca.crt"], nil
}

// setCABundle writes the CA into the caBundle of every webhook of the
// configuration that does not hold it.
func setCABundle(ctx context.Context, c *kube.Client, webhook string, ca []byte) error {
	var mwc struct {
		Webhooks []struct {
			ClientConfig struct {
				CABundle []byte `json:"caBundle"`
			} `json:"clientConfig"`
		} `json:"webhooks"`
	}
	wpath := "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations/" + url.PathEscape(webhook)
	if err := c.Do(ctx, http.MethodGet, wpath, "", nil, &mwc); err != nil {
		return err
	}
	var ops []patchOp
	for i, w := range mwc.Webhooks {
		if !bytes.Equal(w.ClientConfig.CABundle, ca) {
			ops = append(ops, patchOp{"add", fmt.Sprintf("/webhooks/%d/clientConfig/caBundle", i), base64.StdEncoding.EncodeToString(ca)})
		}
	}
	if len(ops) == 0 {
		return nil
	}
	body, _ := json.Marshal(ops)
	return c.Do(ctx, http.MethodPatch, wpath, "application/json-patch+json", body, nil)
}

// keepCABundle puts the CA back when something else rewrites the
// configuration without it: a GitOps controller that applies the
// rendered chart, where the caBundle is empty, would otherwise turn
// injection off for the whole cluster with nothing to see but TLS
// errors in the API server's log.
func keepCABundle(ctx context.Context, c *kube.Client, webhook string, ca []byte, every time.Duration) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
		if err := setCABundle(ctx, c, webhook, ca); err != nil {
			log.Printf("caBundle of %s: %v", webhook, err)
		}
	}
}

func generate(svc, ns string) (caPEM, crtPEM, keyPEM []byte, err error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return
	}
	now := time.Now()
	serial := func() *big.Int { n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120)); return n }
	caTpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "shirudo-webhook-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		return
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return
	}
	tpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: svc + "." + ns + ".svc"},
		DNSNames:  []string{svc, svc + "." + ns, svc + "." + ns + ".svc", svc + "." + ns + ".svc.cluster.local"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, caTpl, &key.PublicKey, caKey)
	if err != nil {
		return
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	crtPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	return
}
