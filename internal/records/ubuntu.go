// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package records

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/component"
)

// ubuntuVEXBase is where Ubuntu publishes its OpenVEX document of each
// CVE, in the repository its documentation names (CC BY-SA 4.0).
const ubuntuVEXBase = "https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/vex/cve/"

// UbuntuVEXURL is where Ubuntu publishes the VEX document of a CVE.
func UbuntuVEXURL(cve string) string {
	return ubuntuVEXBase + strings.Split(cve, "-")[1] + "/" + strings.ToUpper(cve) + ".json"
}

// UbuntuVEXSource is the source id of the entries from Ubuntu's VEX
// document of a CVE.
func UbuntuVEXSource(cve string) string { return "UBUNTU-VEX-" + strings.ToUpper(cve) }

// openVEX is what is read of an OpenVEX document. Ubuntu has written
// the document's timestamp at the top and under "metadata".
type openVEX struct {
	Timestamp string `json:"timestamp"`
	Metadata  struct {
		Timestamp string `json:"timestamp"`
	} `json:"metadata"`
	Statements []struct {
		Vulnerability struct {
			Name string `json:"name"`
		} `json:"vulnerability"`
		Status        string `json:"status"`
		Justification string `json:"justification"`
		Products      []struct {
			ID string `json:"@id"`
		} `json:"products"`
	} `json:"statements"`
}

// ubuntuVEX is an Ubuntu VEX document converted.
type ubuntuVEX struct {
	modified string
	affected []Affected
}

// convertUbuntuVEX takes from Ubuntu's VEX document of a CVE the source
// packages it says are not affected in a release the distro table
// has: Ubuntu's tracker status "not-affected", which the document
// writes as not_affected, vulnerable_code_not_present. Each is the
// empty range: no version of the package in that release is affected.
//
// The rest is left to Ubuntu's OSV record, which the build reads too:
// a product's version in the document is the one in the archive now,
// not the first fixed one, so "fixed" says nothing a range could use;
// "affected" and "under_investigation" are in the OSV record as
// affected; not_affected with component_not_present is Ubuntu's "not
// in release", which says nothing of a package of the name from
// elsewhere. A package the document also names with another status is
// left out.
func convertUbuntuVEX(doc []byte, cve string) (*ubuntuVEX, error) {
	var d openVEX
	if err := json.Unmarshal(doc, &d); err != nil {
		return nil, fmt.Errorf("VEX document: %v", err)
	}
	out := &ubuntuVEX{modified: vexTime(d.Timestamp)}
	if out.modified == "" {
		out.modified = vexTime(d.Metadata.Timestamp)
	}
	notAffected := map[string]component.PURL{}
	other := map[string]bool{}
	for _, s := range d.Statements {
		if !strings.EqualFold(s.Vulnerability.Name, cve) {
			return nil, fmt.Errorf("a statement is about %q", s.Vulnerability.Name)
		}
		clean := s.Status == "not_affected" && s.Justification == "vulnerable_code_not_present"
		for _, p := range s.Products {
			purl, ok := ubuntuSource(p.ID)
			if !ok {
				continue
			}
			k := purl.String()
			if clean {
				notAffected[k] = purl
			} else {
				other[k] = true
			}
		}
	}
	keys := make([]string, 0, len(notAffected))
	for k := range notAffected {
		if !other[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		out.affected = append(out.affected, entry(notAffected[k], UbuntuVEXSource(cve), []Range{span("0", "0")}))
	}
	return out, nil
}

// ubuntuSource is the purl the inventory writes for a source package
// that a VEX product names, pkg:deb/ubuntu/<name>@<version>?arch=source
// &distro=<codename>; false for a binary package, and for a release the
// distro table does not have, the Ubuntu Pro ones among them
// (distro=esm-infra/focal).
func ubuntuSource(id string) (component.PURL, bool) {
	p, err := component.ParsePURL(id)
	if err != nil || p.Type != "deb" || p.Namespace != "ubuntu" || p.Qualifiers["arch"] != "source" {
		return component.PURL{}, false
	}
	v, ok := component.VendorOfCodename("ubuntu", p.Qualifiers["distro"])
	if !ok {
		return component.PURL{}, false
	}
	return component.PURL{Type: v.Type, Namespace: v.Namespace, Name: p.Name}.With("distro", v.Distro), true
}

// vexTime is an OpenVEX timestamp in RFC 3339; Ubuntu writes some
// without a zone, in UTC. "" for none.
func vexTime(s string) string {
	if _, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return s
	}
	if t, err := time.Parse("2006-01-02T15:04:05.999999999", s); err == nil {
		return t.UTC().Format(time.RFC3339Nano)
	}
	return s
}
