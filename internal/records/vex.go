// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package records

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/version"
)

// csaf is what is read of a CSAF VEX document.
type csaf struct {
	Document struct {
		Title    string `json:"title"`
		Tracking struct {
			Current string `json:"current_release_date"`
		} `json:"tracking"`
	} `json:"document"`
	ProductTree struct {
		Branches      []csafBranch `json:"branches"`
		Relationships []struct {
			FullProductName struct {
				ProductID string `json:"product_id"`
			} `json:"full_product_name"`
			ProductReference string `json:"product_reference"`
			RelatesTo        string `json:"relates_to_product_reference"`
		} `json:"relationships"`
	} `json:"product_tree"`
	Vulnerabilities []struct {
		CVE           string `json:"cve"`
		ProductStatus struct {
			Fixed              []string `json:"fixed"`
			KnownAffected      []string `json:"known_affected"`
			KnownNotAffected   []string `json:"known_not_affected"`
			UnderInvestigation []string `json:"under_investigation"`
		} `json:"product_status"`
	} `json:"vulnerabilities"`
}

type csafBranch struct {
	Branches []csafBranch `json:"branches"`
	Product  *struct {
		ProductID string `json:"product_id"`
		Helper    struct {
			CPE  string `json:"cpe"`
			PURL string `json:"purl"`
		} `json:"product_identification_helper"`
	} `json:"product"`
}

// vex is a VEX document converted.
type vex struct {
	cve      string
	title    string
	modified string
	affected []Affected
	// investigating are the purls under investigation.
	investigating []string
	// products are the products of the document that carry a CPE.
	products int
}

// VEXSource is the source id of the entries from Red Hat's VEX
// document of a CVE.
func VEXSource(cve string) string { return "REDHAT-" + strings.ToUpper(cve) }

// ConvertVEX turns Red Hat's CSAF VEX document of a CVE into entries,
// one per release and source package. Products the distro table does
// not map, binary packages, kpatch-patch and container images are left
// out. components keeps only the source packages named; none: all.
//
// A package has lines within one product: the module streams
// (nginx:1.22, nginx:1.24) beside the package of the release itself,
// and in a product of a whole major release (enterprise_linux:9) the
// minor releases, which the dist tag of a fixed version names (el9_6).
// Each line has its own fix, and a version past the fix of one line
// says nothing about another:
//
//   - within a line, a minor release's builds follow one another, so
//     its first fixed build is the fix;
//   - a product named by minor (enterprise_linux:10.1), and a fix whose
//     dist tag names one, is an entry for that minor (rhel-10.1), which
//     a RHEL host carries first, and counts for the major release's
//     entry (rhel-10), which rebuilds and later minors read, with the
//     highest fix of the minors: where the line of a version cannot be
//     told, the later fix decides;
//   - a module stream's range opens at <epoch>:<stream> and the
//     release's own package has what the streams do not claim. Where
//     that cannot be told from the document, the entry says the most
//     that any line says: every version if a line has no fix, else up
//     to the highest fix.
//
// known_affected is "no fix yet", known_not_affected the empty range;
// fixed stands above both within a line.
func ConvertVEX(doc []byte, components []string) ([]Affected, error) {
	v, err := convertVEX(doc, components)
	if err != nil {
		return nil, err
	}
	return v.affected, nil
}

// vexTarget is an entry a status counts for: the package in a release,
// and for the entry of a major release the minor it was said of.
type vexTarget struct {
	purl   component.PURL
	bucket string
}

// vexItem is one product id of a status list, resolved.
type vexItem struct {
	product string      // the product it is a component of
	targets []vexTarget // the entries it counts for
	line    string      // the module stream, "" for the release's own package
	version string      // epoch:version-release, "" where none is named
	src     bool        // a source rpm
}

// vexState is what the document says of one line of a package.
type vexState struct {
	fixed                                string
	affected, notAffected, investigating bool
}

// vexEntry is one package in one release: its lines, and per line what
// was said for each minor release ("" where none is named).
type vexEntry struct {
	purl  component.PURL
	lines map[string]map[string]*vexState
}

// vexTree is the product tree: what each product id stands for.
type vexTree struct {
	cpes, purls map[string]string
	rels        map[string][2]string // product id -> component, product
	keep        map[string]bool
}

func newVEXTree(d *csaf, components []string) *vexTree {
	t := &vexTree{cpes: map[string]string{}, purls: map[string]string{}, rels: map[string][2]string{},
		keep: map[string]bool{}}
	var walk func(bs []csafBranch)
	walk = func(bs []csafBranch) {
		for i := range bs {
			if p := bs[i].Product; p != nil {
				if p.Helper.CPE != "" {
					t.cpes[p.ProductID] = p.Helper.CPE
				}
				if p.Helper.PURL != "" {
					t.purls[p.ProductID] = p.Helper.PURL
				}
			}
			walk(bs[i].Branches)
		}
	}
	walk(d.ProductTree.Branches)
	for _, r := range d.ProductTree.Relationships {
		t.rels[r.FullProductName.ProductID] = [2]string{r.ProductReference, r.RelatesTo}
	}
	for _, c := range components {
		t.keep[c] = true
	}
	return t
}

var (
	distTag    = regexp.MustCompile(`\.el([0-9]+)_([0-9]+)(\.|$)`)
	streamName = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
)

// minorOf is the minor release a status of a major release's product
// was said of: the one the CPE names (enterprise_linux:10.1), else the
// one in the dist tag of the fixed version (el9_6), else "".
func minorOf(cpe, major, ver string) string {
	f := strings.Split(cpe, ":")
	if len(f) > 4 && strings.HasPrefix(f[4], major+".") && streamName.MatchString(f[4]) {
		return f[4]
	}
	if m := distTag.FindStringSubmatch(ver); m != nil && m[1] == major {
		return m[1] + "." + m[2]
	}
	return ""
}

// resolve is the package, line and releases a product id stands for.
func (t *vexTree) resolve(id string) (vexItem, bool) {
	rel, ok := t.rels[id]
	if !ok {
		return vexItem{}, false
	}
	cpe := t.cpes[rel[1]]
	eco, ok := vexEcosystem(cpe)
	if !ok {
		return vexItem{}, false
	}
	p, err := component.ParsePURL(t.purls[rel[0]])
	if err != nil || p.Type != "rpm" || p.Namespace != "redhat" {
		return vexItem{}, false
	}
	arch, hasArch := p.Qualifiers["arch"]
	if (hasArch && arch != "src") || strings.HasPrefix(p.Name, "kpatch-patch") ||
		(len(t.keep) > 0 && !t.keep[p.Name]) {
		return vexItem{}, false
	}
	purl, ok := component.FromOSV(eco, p.Name)
	if !ok || purl.Type != "rpm" || purl.Namespace != "redhat" {
		return vexItem{}, false
	}
	it := vexItem{product: rel[1], version: p.Version, src: arch == "src"}
	if e := p.Qualifiers["epoch"]; it.version != "" && e != "" && e != "0" {
		it.version = e + ":" + it.version
	}
	// rpmmod is name:stream[:version:context].
	if f := strings.Split(p.Qualifiers["rpmmod"], ":"); len(f) >= 2 {
		it.line = f[0] + ":" + f[1]
	}
	release := strings.TrimPrefix(purl.Qualifiers["distro"], "rhel-")
	if strings.Contains(release, ".") { // a minor release's own stream
		it.targets = []vexTarget{{purl, ""}}
		return it, true
	}
	minor := minorOf(cpe, release, it.version)
	it.targets = []vexTarget{{purl, minor}}
	if minor != "" {
		if v, ok := component.VendorOf("Red Hat:rhel_eus:" + minor); ok {
			it.targets = append(it.targets, vexTarget{purl.With("distro", v.Distro), ""})
		}
	}
	return it, true
}

// vexStatus collects what the statuses say, per entry, line and minor.
type vexStatus struct {
	tree    *vexTree
	entries map[string]*vexEntry
}

func (s *vexStatus) states(it vexItem) []*vexState {
	var out []*vexState
	for _, t := range it.targets {
		k := t.purl.String()
		e := s.entries[k]
		if e == nil {
			e = &vexEntry{purl: t.purl, lines: map[string]map[string]*vexState{}}
			s.entries[k] = e
		}
		if e.lines[it.line] == nil {
			e.lines[it.line] = map[string]*vexState{}
		}
		if e.lines[it.line][t.bucket] == nil {
			e.lines[it.line][t.bucket] = &vexState{}
		}
		out = append(out, e.lines[it.line][t.bucket])
	}
	return out
}

// fixed takes the fixed list: the source rpms with their versions.
// Builds of one minor release follow one another: the lowest is its fix.
func (s *vexStatus) fixed(ids []string) {
	for _, id := range ids {
		it, ok := s.tree.resolve(id)
		if !ok || !it.src || it.version == "" {
			continue
		}
		for _, st := range s.states(it) {
			if st.fixed == "" || version.Compare(version.RPM, it.version, st.fixed) < 0 {
				st.fixed = it.version
			}
		}
	}
}

// unfixed takes a status without a fix. It names packages without a
// version: the source package as "kernel.src", and next to it every
// binary package by its bare name. The bare names are read only for a
// product that lists no source package.
func (s *vexStatus) unfixed(ids []string, set func(*vexState)) {
	var items []vexItem
	hasSrc := map[string]bool{}
	for _, id := range ids {
		it, ok := s.tree.resolve(id)
		if !ok || it.version != "" {
			continue
		}
		items = append(items, it)
		if it.src {
			hasSrc[it.product] = true
		}
	}
	for _, it := range items {
		if it.src || !hasSrc[it.product] {
			for _, st := range s.states(it) {
				set(st)
			}
		}
	}
}

// inherit gives the entry of a minor release the module streams of its
// major release's entry that it does not have itself: a module stream
// of the release is the same in each of its minors.
func (s *vexStatus) inherit() {
	for _, e := range s.entries {
		d := e.purl.Qualifiers["distro"]
		i := strings.LastIndexByte(d, '.')
		if i < 0 {
			continue
		}
		up := s.entries[e.purl.With("distro", d[:i]).String()]
		if up == nil {
			continue
		}
		for line, st := range up.lines {
			if _, has := e.lines[line]; line != "" && !has {
				e.lines[line] = st
			}
		}
	}
}

// lineState is what the minors of a line say together: of several
// fixes the highest counts, and no fix yet in a minor that is named
// stands above a fix in another. A status said of the release as a
// whole, without a fix, yields to a fix as it does within a minor.
func lineState(buckets map[string]*vexState) vexState {
	var out vexState
	for minor, b := range buckets {
		switch {
		case b.fixed != "":
			if out.fixed == "" || version.Compare(version.RPM, b.fixed, out.fixed) > 0 {
				out.fixed = b.fixed
			}
		case b.affected && minor != "":
			out.affected = true
		}
	}
	if out.affected {
		out.fixed = ""
	}
	if out.affected || out.fixed != "" {
		return out
	}
	for _, b := range buckets {
		out.affected = out.affected || b.affected
		out.notAffected = out.notAffected || b.notAffected
		out.investigating = out.investigating || b.investigating
	}
	if out.affected {
		out.notAffected, out.investigating = false, false
	} else if out.notAffected {
		out.investigating = false
	}
	return out
}

func span(introduced, fixed string) Range {
	evs := []Event{{Introduced: introduced}}
	if fixed != "" {
		evs = append(evs, Event{Fixed: fixed})
	}
	return Range{Type: "ECOSYSTEM", Events: evs}
}

// most is the most that any line of an entry says, for an entry whose
// lines cannot be told apart by version.
func most(lines map[string]vexState) (ranges []Range, all bool) {
	top := ""
	for _, st := range lines {
		if st.affected || st.investigating {
			return nil, true
		}
		if st.fixed != "" && (top == "" || version.Compare(version.RPM, st.fixed, top) > 0) {
			top = st.fixed
		}
	}
	if top == "" {
		return []Range{span("0", "0")}, false
	}
	return []Range{span("0", top)}, false
}

func epochOf(v string) int {
	e, _, ok := strings.Cut(v, ":")
	n, err := strconv.Atoi(e)
	if !ok || err != nil {
		return 0
	}
	return n
}

// ranges are the ranges of an entry with module streams. Each stream
// with a fix claims the versions from <epoch>:<stream> up to the next
// stream, the last one up to the next epoch; the release's own package
// has the versions no stream claims. ok is false where the document
// does not let the lines be told apart.
func lineRanges(lines map[string]vexState) (out []Range, ok bool) {
	type mod struct{ from, fixed string }
	var mods []mod
	top := 0
	for line, st := range lines {
		if line == "" || st.notAffected {
			continue
		}
		_, stream, _ := strings.Cut(line, ":")
		if st.fixed == "" || !streamName.MatchString(stream) {
			return nil, false
		}
		from := stream
		if e := epochOf(st.fixed); e > 0 {
			from = strconv.Itoa(e) + ":" + stream
		}
		if version.Compare(version.RPM, from, st.fixed) > 0 {
			return nil, false
		}
		mods = append(mods, mod{from, st.fixed})
		top = max(top, epochOf(st.fixed)+1)
	}
	if len(mods) == 0 {
		return nil, false
	}
	sort.Slice(mods, func(i, j int) bool { return version.Compare(version.RPM, mods[i].from, mods[j].from) < 0 })
	for i := 1; i < len(mods); i++ {
		if version.Compare(version.RPM, mods[i-1].fixed, mods[i].from) >= 0 {
			return nil, false
		}
	}
	above := strconv.Itoa(top) + ":0"
	own, has := lines[""]
	switch {
	case !has || own.notAffected:
		// Nothing is said of the versions below the first stream: they
		// are taken to be of it.
		mods[0].from = "0"
	case own.investigating:
		return nil, false
	case own.affected:
		out = append(out, span("0", mods[0].from), span(above, ""))
	case version.Compare(version.RPM, own.fixed, mods[0].from) < 0:
		out = append(out, span("0", own.fixed))
	case version.Compare(version.RPM, own.fixed, above) >= 0:
		out = append(out, span("0", mods[0].from), span(above, own.fixed))
	default:
		return nil, false
	}
	for _, m := range mods {
		out = append(out, span(m.from, m.fixed))
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Events[0].Introduced, out[j].Events[0].Introduced
		return a != b && (a == "0" || b != "0" && version.Compare(version.RPM, a, b) < 0)
	})
	merged := out[:1]
	for _, r := range out[1:] {
		last := &merged[len(merged)-1]
		if len(last.Events) == 2 && last.Events[1].Fixed == r.Events[0].Introduced {
			last.Events = append(last.Events[:1], r.Events[1:]...)
			continue
		}
		merged = append(merged, r)
	}
	return merged, true
}

// emit writes the entry of one package in one release; investigating
// is true for one Red Hat has not decided on, which gets no entry.
func (e *vexEntry) emit(source string) (a Affected, investigating bool) {
	lines := map[string]vexState{}
	for line, buckets := range e.lines {
		lines[line] = lineState(buckets)
	}
	if own, alone := lines[""]; alone && len(lines) == 1 {
		switch {
		case own.fixed != "":
			return entry(e.purl, source, []Range{span("0", own.fixed)}), false
		case own.affected:
			return entry(e.purl, source, nil), false
		case own.notAffected:
			return entry(e.purl, source, []Range{span("0", "0")}), false
		}
		return Affected{}, true
	}
	undecided := true
	for _, st := range lines {
		if st.fixed != "" || st.affected || st.notAffected {
			undecided = false
		}
	}
	if undecided {
		return Affected{}, true
	}
	if rs, ok := lineRanges(lines); ok {
		return entry(e.purl, source, rs), false
	}
	rs, all := most(lines)
	if all {
		rs = nil
	}
	return entry(e.purl, source, rs), false
}

func convertVEX(doc []byte, components []string) (*vex, error) {
	var d csaf
	if err := json.Unmarshal(doc, &d); err != nil {
		return nil, fmt.Errorf("VEX document: %v", err)
	}
	if len(d.Vulnerabilities) == 0 {
		return nil, fmt.Errorf("VEX document: no vulnerabilities")
	}
	vuln := &d.Vulnerabilities[0]
	out := &vex{cve: vuln.CVE, title: d.Document.Title, modified: d.Document.Tracking.Current}
	s := &vexStatus{tree: newVEXTree(&d, components), entries: map[string]*vexEntry{}}
	out.products = len(s.tree.cpes)
	s.fixed(vuln.ProductStatus.Fixed)
	s.unfixed(vuln.ProductStatus.KnownAffected, func(st *vexState) { st.affected = true })
	s.unfixed(vuln.ProductStatus.KnownNotAffected, func(st *vexState) { st.notAffected = true })
	s.unfixed(vuln.ProductStatus.UnderInvestigation, func(st *vexState) { st.investigating = true })
	s.inherit()
	source := VEXSource(vuln.CVE)
	for k, e := range s.entries {
		a, investigating := e.emit(source)
		if investigating {
			out.investigating = append(out.investigating, k)
			continue
		}
		out.affected = append(out.affected, a)
	}
	out.affected = normalise(out.affected)
	sort.Strings(out.investigating)
	return out, nil
}

// vexEcosystem is the OSV ecosystem name of a Red Hat product's CPE,
// which the distro table reads:
//
//	cpe:/o:redhat:enterprise_linux:9::baseos  Red Hat:enterprise_linux:9::baseos
//	cpe:/a:redhat:rhel_eus:9.6::appstream     Red Hat:rhel_eus:9.6::appstream
func vexEcosystem(cpe string) (string, bool) {
	for _, pre := range []string{"cpe:/o:redhat:", "cpe:/a:redhat:"} {
		if rest, ok := strings.CutPrefix(cpe, pre); ok && rest != "" {
			return "Red Hat:" + rest, true
		}
	}
	return "", false
}
