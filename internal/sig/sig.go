// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package sig verifies, and for the publishing commands makes, the
// detached signatures over the registry's manifests: a CMS SignedData
// (RFC 5652) without content, signed with ML-DSA-87 (FIPS 204, in CMS as
// RFC 9882 puts it) by the registry's data key. The data key is not the
// key that signs BPF code: what it signs is data, the entry point, the
// package indexes and the records, and shirudo never sees it.
//
// The verification is the agent's own, in Go (cloudflare/circl's
// ML-DSA-87), against the public keys the operator installed: no
// certificate chain, no time, no revocation. A signature counts when one
// of its signer infos verifies under one of those keys.
package sig

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"os"
	"os/exec"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// MediaType is the signature's media type, as the artifactType of its
// referrer manifest and as its one layer's media type.
const MediaType = "application/vnd.shirudo.signature.v1+cms"

// MaxSize bounds a signature document: an ML-DSA-87 signature is 4627
// bytes, the rest is a few attributes and identifiers.
const MaxSize = 64 << 10

var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	// OIDMLDSA87 is id-ml-dsa-87.
	OIDMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

type algorithm struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type encapContent struct {
	EContentType asn1.ObjectIdentifier
	EContent     asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type signedData struct {
	Version          int
	DigestAlgorithms []algorithm `asn1:"set"`
	EncapContentInfo encapContent
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      []signerInfo  `asn1:"set"`
}

type signerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    algorithm
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm algorithm
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

// PublicKey is a data key the host trusts.
type PublicKey struct {
	key *mldsa87.PublicKey
	// ID is the key's SHA-256 over its encoding, for messages and for
	// the signer identifier of the signatures it makes.
	ID []byte
}

// Bytes is the raw public key.
func (k *PublicKey) Bytes() []byte { return k.key.Bytes() }

// String is the first bytes of the key's ID in hex.
func (k *PublicKey) String() string { return fmt.Sprintf("ml-dsa-87:%x", k.ID[:8]) }

type spki struct {
	Algorithm algorithm
	PublicKey asn1.BitString
}

func newPublicKey(raw []byte) (*PublicKey, error) {
	var pk mldsa87.PublicKey
	if err := pk.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("not an ML-DSA-87 public key: %w", err)
	}
	id := sha256.Sum256(raw)
	return &PublicKey{key: &pk, ID: id[:]}, nil
}

// ParsePublicKeys reads the PEM "PUBLIC KEY" blocks of data: each a
// SubjectPublicKeyInfo of id-ml-dsa-87, without parameters. Anything else
// in the file is refused, so that a key of another kind is not silently
// left out.
func ParsePublicKeys(data []byte) ([]*PublicKey, error) {
	var out []*PublicKey
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("a PEM block of type %q, want PUBLIC KEY", block.Type)
		}
		var info spki
		rest, err := asn1.Unmarshal(block.Bytes, &info)
		if err != nil || len(rest) > 0 {
			return nil, errors.New("a PUBLIC KEY that is no SubjectPublicKeyInfo")
		}
		if !info.Algorithm.Algorithm.Equal(OIDMLDSA87) || len(info.Algorithm.Parameters.FullBytes) > 0 {
			return nil, fmt.Errorf("a public key of algorithm %v, want ML-DSA-87 (%v)", info.Algorithm.Algorithm, OIDMLDSA87)
		}
		k, err := newPublicKey(info.PublicKey.RightAlign())
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	if len(bytes.TrimSpace(data)) > 0 {
		return nil, errors.New("text that is no PEM block")
	}
	if len(out) == 0 {
		return nil, errors.New("no PUBLIC KEY block")
	}
	return out, nil
}

// LoadPublicKeys reads a PEM file of data keys.
func LoadPublicKeys(path string) ([]*PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	keys, err := ParsePublicKeys(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return keys, nil
}

// MarshalPublicKey is a raw ML-DSA-87 public key as a PEM SubjectPublicKeyInfo.
func MarshalPublicKey(raw []byte) ([]byte, error) {
	if _, err := newPublicKey(raw); err != nil {
		return nil, err
	}
	der, err := asn1.Marshal(spki{Algorithm: algorithm{Algorithm: OIDMLDSA87},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: 8 * len(raw)}})
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

func digestOf(alg asn1.ObjectIdentifier) (hash.Hash, bool) {
	switch {
	case alg.Equal(oidSHA256):
		return sha256.New(), true
	case alg.Equal(oidSHA384):
		return sha512.New384(), true
	case alg.Equal(oidSHA512):
		return sha512.New(), true
	}
	return nil, false
}

// Verify returns nil when signature is a CMS SignedData without content
// of which one signer info, signed with ML-DSA-87, verifies over content
// under one of keys. With signed attributes the signature is over them
// (DER, as a SET) and they must hold the content type id-data and the
// message digest of content; without, it is over content itself.
func Verify(content, signature []byte, keys []*PublicKey) error {
	if len(keys) == 0 {
		return errors.New("no data key to verify with")
	}
	if len(signature) > MaxSize {
		return fmt.Errorf("a signature of %d bytes, more than %d", len(signature), MaxSize)
	}
	var ci contentInfo
	if rest, err := asn1.Unmarshal(signature, &ci); err != nil || len(rest) > 0 {
		return errors.New("not a CMS ContentInfo")
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return errors.New("not a CMS SignedData")
	}
	var sd signedData
	if rest, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil || len(rest) > 0 {
		return fmt.Errorf("not a CMS SignedData: %v", err)
	}
	if !sd.EncapContentInfo.EContentType.Equal(oidData) {
		return errors.New("the signed content is not of type id-data")
	}
	if len(sd.EncapContentInfo.EContent.FullBytes) > 0 {
		return errors.New("the signature carries content: it must be detached")
	}
	if len(sd.SignerInfos) == 0 {
		return errors.New("no signer")
	}
	var why []string
	for i := range sd.SignerInfos {
		err := verifySigner(&sd.SignerInfos[i], content, keys)
		if err == nil {
			return nil
		}
		why = append(why, err.Error())
	}
	return fmt.Errorf("no signer verifies under the data keys: %v", why)
}

func verifySigner(si *signerInfo, content []byte, keys []*PublicKey) error {
	if !si.SignatureAlgorithm.Algorithm.Equal(OIDMLDSA87) || len(si.SignatureAlgorithm.Parameters.FullBytes) > 0 {
		return fmt.Errorf("signature algorithm %v, not ML-DSA-87", si.SignatureAlgorithm.Algorithm)
	}
	if len(si.Signature) != mldsa87.SignatureSize {
		return fmt.Errorf("an ML-DSA-87 signature of %d bytes", len(si.Signature))
	}
	msg := content
	if len(si.SignedAttrs.FullBytes) > 0 {
		h, ok := digestOf(si.DigestAlgorithm.Algorithm)
		if !ok {
			return fmt.Errorf("digest algorithm %v", si.DigestAlgorithm.Algorithm)
		}
		h.Write(content)
		if err := checkAttributes(si.SignedAttrs.Bytes, h.Sum(nil)); err != nil {
			return err
		}
		// Signed as a SET OF, not as the [0] IMPLICIT it is carried in.
		msg = append([]byte{0x31}, si.SignedAttrs.FullBytes[1:]...)
	}
	for _, k := range keys {
		if mldsa87.Verify(k.key, msg, nil, si.Signature) {
			return nil
		}
	}
	return errors.New("the signature does not verify")
}

// checkAttributes: the content type is id-data and the message digest
// is digest, each once.
func checkAttributes(der []byte, digest []byte) error {
	var gotType, gotDigest int
	for len(der) > 0 {
		var a attribute
		rest, err := asn1.Unmarshal(der, &a)
		if err != nil {
			return errors.New("signed attributes that cannot be read")
		}
		der = rest
		var values []asn1.RawValue
		if _, err := asn1.UnmarshalWithParams(a.Values.FullBytes, &values, "set"); err != nil || len(values) != 1 {
			return errors.New("a signed attribute without exactly one value")
		}
		switch {
		case a.Type.Equal(oidContentType):
			var t asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(values[0].FullBytes, &t); err != nil || !t.Equal(oidData) {
				return errors.New("the signed content type is not id-data")
			}
			gotType++
		case a.Type.Equal(oidMessageDigest):
			var d []byte
			if _, err := asn1.Unmarshal(values[0].FullBytes, &d); err != nil || !bytes.Equal(d, digest) {
				return errors.New("the signed message digest is not that of the manifest")
			}
			gotDigest++
		}
	}
	if gotType != 1 || gotDigest != 1 {
		return errors.New("the signed attributes need one content type and one message digest")
	}
	return nil
}

// Signer makes a raw ML-DSA-87 signature (pure, empty context) over
// the bytes it is given: a key behind a command, or a key in memory
// for the tests.
type Signer interface {
	Sign(message []byte) ([]byte, error)
	// PublicKey is the raw public key, for the signer identifier; nil
	// when it is not known.
	PublicKey() []byte
}

// KeySigner signs with a private key in memory. It is for tests and for
// throwaway keys, not for the registry's data key.
type KeySigner struct{ Key *mldsa87.PrivateKey }

func (k KeySigner) Sign(msg []byte) ([]byte, error) {
	sig := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(k.Key, msg, nil, true, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func (k KeySigner) PublicKey() []byte { return k.Key.Public().(*mldsa87.PublicKey).Bytes() }

// CommandSigner runs a command, as SHIRUDO_SIGNER does for packages:
// the bytes to sign on its standard input, the raw ML-DSA-87 signature
// on its standard output (/bin/sh -c COMMAND). Key is the raw public
// key (PublicKey.Bytes), to check each signature before it is published;
// nil checks nothing.
type CommandSigner struct {
	Command string
	Key     []byte
}

func (c CommandSigner) Sign(msg []byte) ([]byte, error) {
	cmd := exec.Command("/bin/sh", "-c", c.Command)
	cmd.Stdin = bytes.NewReader(msg)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("the signer command: %w", err)
	}
	return out, nil
}

func (c CommandSigner) PublicKey() []byte { return c.Key }

// GenerateKey makes a throwaway key pair: the signer and the public key
// as PEM. For tests and labs; never for the registry's data key.
func GenerateKey() (KeySigner, []byte, error) {
	pk, sk, err := mldsa87.GenerateKey(nil)
	if err != nil {
		return KeySigner{}, nil, err
	}
	pemKey, err := MarshalPublicKey(pk.Bytes())
	return KeySigner{Key: sk}, pemKey, err
}

// Sign makes the detached signature Verify takes: one signer info,
// SHA-512 message digest, the content type, the message digest and the
// signing time as signed attributes, the signer named by the SHA-256 of
// its public key (subjectKeyIdentifier).
func Sign(content []byte, s Signer, now time.Time) ([]byte, error) {
	sum := sha512.Sum512(content)
	attr := func(t asn1.ObjectIdentifier, v any) (attribute, error) {
		der, err := asn1.Marshal(v)
		if err != nil {
			return attribute{}, err
		}
		set, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: der})
		return attribute{Type: t, Values: asn1.RawValue{FullBytes: set}}, err
	}
	var attrs []attribute
	for _, a := range []struct {
		t asn1.ObjectIdentifier
		v any
	}{{oidContentType, oidData}, {oidSigningTime, now.UTC()}, {oidMessageDigest, sum[:]}} {
		x, err := attr(a.t, a.v)
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, x)
	}
	var body []byte
	for _, a := range sortAttrs(attrs) {
		der, err := asn1.Marshal(a)
		if err != nil {
			return nil, err
		}
		body = append(body, der...)
	}
	asSet, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: body})
	if err != nil {
		return nil, err
	}
	signature, err := s.Sign(asSet)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	if len(signature) != mldsa87.SignatureSize {
		return nil, fmt.Errorf("sign: %d bytes back, not an ML-DSA-87 signature", len(signature))
	}
	if pub := s.PublicKey(); pub != nil {
		pk, err := newPublicKey(pub)
		if err != nil {
			return nil, err
		}
		if !mldsa87.Verify(pk.key, asSet, nil, signature) {
			return nil, errors.New("sign: the signature does not verify under the signer's public key")
		}
	}
	var ski []byte
	if pub := s.PublicKey(); pub != nil {
		id := sha256.Sum256(pub)
		ski = id[:20]
	}
	sid, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: ski})
	if err != nil {
		return nil, err
	}
	si := signerInfo{Version: 3, SID: asn1.RawValue{FullBytes: sid},
		DigestAlgorithm:    algorithm{Algorithm: oidSHA512},
		SignedAttrs:        asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: body},
		SignatureAlgorithm: algorithm{Algorithm: OIDMLDSA87}, Signature: signature}
	sd := signedData{Version: 3, DigestAlgorithms: []algorithm{{Algorithm: oidSHA512}},
		EncapContentInfo: encapContent{EContentType: oidData}, SignerInfos: []signerInfo{si}}
	inner, err := asn1.Marshal(sd)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(contentInfo{ContentType: oidSignedData, Content: asn1.RawValue{Class: asn1.ClassContextSpecific,
		Tag: 0, IsCompound: true, Bytes: inner}})
}

// sortAttrs orders attributes by their DER encoding, as a SET OF is.
func sortAttrs(in []attribute) []attribute {
	type enc struct {
		a   attribute
		der []byte
	}
	var e []enc
	for _, a := range in {
		der, _ := asn1.Marshal(a)
		e = append(e, enc{a, der})
	}
	for i := 1; i < len(e); i++ {
		for j := i; j > 0 && bytes.Compare(e[j].der, e[j-1].der) < 0; j-- {
			e[j], e[j-1] = e[j-1], e[j]
		}
	}
	out := make([]attribute, len(e))
	for i := range e {
		out[i] = e[i].a
	}
	return out
}
