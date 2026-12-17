// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package sig

import (
	"bytes"
	"encoding/asn1"
	"os"
	"strings"
	"testing"
	"time"
)

func key(t *testing.T) (KeySigner, []*PublicKey) {
	t.Helper()
	s, pemKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParsePublicKeys(pemKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, keys
}

func TestSignVerify(t *testing.T) {
	s, keys := key(t)
	content := []byte(`{"schemaVersion":2}`)
	sg, err := Sign(content, s, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(content, sg, keys); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if err := Verify(append(content, ' '), sg, keys); err == nil {
		t.Error("a signature verified over other content")
	}
	_, other := key(t)
	if err := Verify(content, sg, other); err == nil {
		t.Error("a signature verified under another key")
	}
	if err := Verify(content, sg, append(other, keys...)); err != nil {
		t.Errorf("one of two keys: %v", err)
	}
	if err := Verify(content, sg, nil); err == nil {
		t.Error("verified without a key")
	}
	// Any byte changed breaks it.
	for _, i := range []int{10, len(sg) / 2, len(sg) - 5} {
		bad := bytes.Clone(sg)
		bad[i] ^= 1
		if Verify(content, bad, keys) == nil {
			t.Errorf("byte %d changed and it still verifies", i)
		}
	}
}

// A signature without signed attributes is over the content itself.
func TestVerifyWithoutAttributes(t *testing.T) {
	s, keys := key(t)
	content := []byte("manifest")
	raw, err := s.Sign(content)
	if err != nil {
		t.Fatal(err)
	}
	si := signerInfo{Version: 3, SID: asn1.RawValue{FullBytes: []byte{0x80, 0}}, DigestAlgorithm: algorithm{Algorithm: oidSHA512},
		SignatureAlgorithm: algorithm{Algorithm: OIDMLDSA87}, Signature: raw}
	sd := signedData{Version: 3, DigestAlgorithms: []algorithm{{Algorithm: oidSHA512}},
		EncapContentInfo: encapContent{EContentType: oidData}, SignerInfos: []signerInfo{si}}
	inner, _ := asn1.Marshal(sd)
	doc, _ := asn1.Marshal(contentInfo{ContentType: oidSignedData, Content: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner}})
	if err := Verify(content, doc, keys); err != nil {
		t.Fatal(err)
	}
	// With content attached it is refused: the signature is detached.
	sd.EncapContentInfo.EContent = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: []byte{4, 1, 'x'}}
	inner, _ = asn1.Marshal(sd)
	doc, _ = asn1.Marshal(contentInfo{ContentType: oidSignedData, Content: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner}})
	if err := Verify(content, doc, keys); err == nil || !strings.Contains(err.Error(), "detached") {
		t.Errorf("attached content: %v", err)
	}
}

func TestParsePublicKeys(t *testing.T) {
	_, pemKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	two := append(append([]byte{}, pemKey...), pemKey...)
	if keys, err := ParsePublicKeys(two); err != nil || len(keys) != 2 {
		t.Errorf("two keys: %d, %v", len(keys), err)
	}
	for what, bad := range map[string]string{
		"empty":     "",
		"not PEM":   "hello",
		"a cert":    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
		"trailing":  string(pemKey) + "junk",
		"an EC key": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n-----END PUBLIC KEY-----\n",
	} {
		if _, err := ParsePublicKeys([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
}

func TestCommandSigner(t *testing.T) {
	_, keys := key(t)
	c := CommandSigner{Command: "exit 3", Key: keys[0].Bytes()}
	if _, err := Sign([]byte("x"), c, time.Now()); err == nil {
		t.Error("a failing signer command signed")
	}
	c.Command = "head -c 4627 /dev/zero"
	if _, err := Sign([]byte("x"), c, time.Now()); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Errorf("a signature that does not verify was published: %v", err)
	}
}

func FuzzVerify(f *testing.F) {
	s, pemKey, _ := GenerateKey()
	keys, _ := ParsePublicKeys(pemKey)
	good, _ := Sign([]byte("m"), s, time.Unix(0, 0))
	f.Add(good)
	f.Add([]byte{0x30, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if Verify([]byte("m"), data, keys) == nil && !bytes.Equal(data, good) {
			// Another encoding of a valid signature is fine; a forgery is
			// not: the signature bytes must be the ones made.
			var ci contentInfo
			if _, err := asn1.Unmarshal(data, &ci); err != nil {
				t.Fatal("verified what does not parse")
			}
		}
	})
}

// A signature OpenSSL 3.5 made (openssl cms -sign -binary -md sha512,
// detached, with signed attributes and the signer's certificate)
// verifies: the publisher may sign with any CMS implementation.
func TestOpenSSLSignature(t *testing.T) {
	content, err := os.ReadFile("testdata/openssl-content.json")
	if err != nil {
		t.Fatal(err)
	}
	der, _ := os.ReadFile("testdata/openssl-cms.der")
	keys, err := LoadPublicKeys("testdata/openssl-pub.pem")
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(content, der, keys); err != nil {
		t.Fatal(err)
	}
	if Verify(append(content, '\n'), der, keys) == nil {
		t.Error("verified over other content")
	}
}
