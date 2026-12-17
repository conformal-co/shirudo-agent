// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package version

import (
	"encoding/json"
	"math/rand"
	"os"
	"strings"
	"testing"
)

type compareCase struct {
	Ordering Ordering `json:"ordering"`
	A        string   `json:"a"`
	B        string   `json:"b"`
	Want     int      `json:"want"`
}

func loadCases(t testing.TB) []compareCase {
	b, err := os.ReadFile("../../testdata/match-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Compare []compareCase `json:"compare"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Compare
}

// The shared cases, each also the other way round and against itself.
func TestCompareCases(t *testing.T) {
	cases := loadCases(t)
	if len(cases) < 100 {
		t.Fatalf("%d cases", len(cases))
	}
	seen := map[Ordering]int{}
	for _, c := range cases {
		if !Known(c.Ordering) {
			t.Fatalf("unknown ordering %q", c.Ordering)
		}
		seen[c.Ordering]++
		if got := Compare(c.Ordering, c.A, c.B); got != c.Want {
			t.Errorf("%s: Compare(%q, %q) = %d, want %d", c.Ordering, c.A, c.B, got, c.Want)
		}
		if got := Compare(c.Ordering, c.B, c.A); got != -c.Want {
			t.Errorf("%s: Compare(%q, %q) = %d, want %d", c.Ordering, c.B, c.A, got, -c.Want)
		}
		for _, v := range []string{c.A, c.B} {
			if got := Compare(c.Ordering, v, v); got != 0 {
				t.Errorf("%s: Compare(%q, itself) = %d", c.Ordering, v, got)
			}
		}
	}
	for _, o := range Orderings {
		if seen[o] < 10 {
			t.Errorf("%s: %d cases", o, seen[o])
		}
	}
}

func TestForType(t *testing.T) {
	for typ, want := range map[string]Ordering{"deb": Dpkg, "rpm": RPM, "apk": APK, "pypi": PEP440,
		"npm": SemVer, "maven": Maven, "composer": Composer, "generic": Generic, "gem": Generic, "nuget": Generic, "new": Generic} {
		if got := ForType(typ); got != want {
			t.Errorf("ForType(%q) = %s, want %s", typ, got, want)
		}
	}
}

// Sorted lists: every pair in order, which a pairwise case cannot show.
func TestChains(t *testing.T) {
	chains := map[Ordering][]string{
		Dpkg:     {"1.0~rc1-1", "1.0-1", "1.0-1ubuntu0.1", "1.0-1ubuntu0.2", "1.0-2", "1.0+dfsg-1", "1.1-1", "1:0.1-1"},
		RPM:      {"5.14.0-70.el9", "5.14.0-427.el9", "5.14.0-570.el9", "5.14.0-570.12.1.el9_6", "5.14.0-570.64.1.el9_6", "5.14.0-611.5.1.el9_7", "1:1.0-1"},
		APK:      {"1.2_alpha1", "1.2_beta1", "1.2_rc1", "1.2", "1.2-r1", "1.2_p1", "1.2a", "1.2.1"},
		SemVer:   {"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"},
		PEP440:   {"1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0b1", "1.0rc1", "1.0", "1.0+local", "1.0.post1.dev1", "1.0.post1", "1.1", "1!0.1"},
		Maven:    {"1.0-alpha-1", "1.0-beta-1", "1.0-m1", "1.0-rc1", "1.0-SNAPSHOT", "1.0", "1.0-sp1", "1.0.1", "1.1"},
		Composer: {"1.0.0-dev", "1.0.0-alpha1", "1.0.0-beta1", "1.0.0-RC1", "1.0.0", "1.0.0-p1", "1.0.1"},
		Generic:  {"6.8", "6.8.0-149", "6.8.0-1070", "6.9", "6.14.0-37", "6.15"},
	}
	// The generic ordering in full: letters on their own, pre- and
	// post-release words, numbers.
	chains["generic words"] = []string{"1.0.0.dev1", "1.0a1", "1.0.0-alpha.2", "1.0b1", "1.0.0-rc", "1.0.0-rc.1", "1.0.0rc2",
		"1.0.0foo", "1.0", "1.0a", "1.0b", "1.0m", "1.0.p1", "1.0.post1", "1.0w", "1.0.0.1", "1.0.1"}
	chains["generic openssl"] = []string{"1.0.2", "1.0.2a", "1.0.2k-fips", "1.0.2p", "1.0.2q", "1.1.0", "1.1.1", "1.1.1a",
		"1.1.1d", "1.1.1k", "1.1.1m", "1.1.1w", "3.0.0"}
	chains["generic openssh"] = []string{"9.5p1", "9.6", "9.6p1", "9.6p2", "9.6.1", "9.7p1"}
	for name, l := range chains {
		o := Ordering(strings.Fields(string(name))[0])
		for i := range l {
			for j := range l {
				want := sign(i - j)
				if got := Compare(o, l[i], l[j]); got != want {
					t.Errorf("%s: Compare(%q, %q) = %d, want %d", o, l[i], l[j], got, want)
				}
			}
		}
	}
}

// Equal versions: the same release however many zeros it is written
// with, with or without what follows it.
func TestGenericEqual(t *testing.T) {
	for _, c := range [][2]string{{"9.6", "9.6.0"}, {"9.6p1", "9.6.0p1"}, {"1.0.post1", "1.0.0.post1"}, {"1.0", "1.0.final"},
		{"1.0-rc", "1.0.0-rc.0"}, {"V1.2", "1.2.0+build5"}, {"1.0.0-RC1", "1.0rc1"}} {
		if got := Compare(Generic, c[0], c[1]); got != 0 {
			t.Errorf("Compare(%q, %q) = %d, want 0", c[0], c[1], got)
		}
	}
}

// A string that is no version of its ecosystem is before every version
// of it, whatever it looks like.
func TestUnparsed(t *testing.T) {
	for o, c := range map[Ordering][2]string{SemVer: {"9.x.y.z.1", "0.0.1"}, PEP440: {"9.0-final-x", "0.1"},
		APK: {"9.0_foo", "0.1"}, Dpkg: {"x:9.0", "0.1"}, Composer: {"9.0.0.0.0.1", "0.1"}} {
		if got := Compare(o, c[0], c[1]); got != -1 {
			t.Errorf("%s: Compare(%q, %q) = %d, want -1", o, c[0], c[1], got)
		}
		if got := Compare(o, c[1], c[0]); got != 1 {
			t.Errorf("%s: Compare(%q, %q) = %d, want 1", o, c[1], c[0], got)
		}
	}
	// A fourth number is read too.
	if got := Compare(SemVer, "4.0.0.1", "4.0.0"); got != 1 {
		t.Errorf("Compare(4.0.0.1, 4.0.0) = %d", got)
	}
}

// Every ordering is an order: for random triples of strings made of the
// pieces versions are made of, well-formed or not, a <= b and b <= c
// give a <= c, equality is transitive, and b against a is a against b
// turned round.
func TestOrder(t *testing.T) {
	pieces := map[Ordering][]string{
		Generic: {"0", "1", "2", "10", ".", ".", "-", "rc", "a", "b", "p", "w", "x", "final", "post", "foo", "+b", "v"},
		Dpkg:    {"0", "1", "2", "10", ".", ".", "-", "~", "+", "a", ":", "ubuntu"},
		RPM:     {"0", "1", "2", "10", ".", ".", "-", "~", "^", "a", "el9", ":"},
		APK:     {"0", "1", "2", "10", "01", ".", ".", "_rc", "_p", "-r", "a", "_git", "x", "~ab"},
		SemVer:  {"0", "1", "2", "10", ".", ".", "-", "rc", "alpha", "beta", "snapshot", "+b", ".0", "v"},
		PEP440:  {"0", "1", "2", "10", ".", ".", "-", "rc", "a", "b", "dev", "post", "+l", "x", "!"},
		// Maven's own order is not transitive once a word that is no
		// qualifier, or an empty item, comes in (1 < 1.a < 1.rc < 1 with
		// maven-artifact 3.9); here are the pieces of versions it orders.
		Maven:    {".0", ".1", ".2", ".10", "-1", "-alpha", "-beta1", "-rc", "-rc2", "-SNAPSHOT", "-sp1", "a1", "b2", "m3"},
		Composer: {"0", "1", "2", "10", ".", ".", "-", "RC", "beta", "dev", "p", "x", "dev-", "@dev"},
	}
	n := 50000
	if testing.Short() {
		n = 5000
	}
	r := rand.New(rand.NewSource(2))
	for _, o := range Orderings {
		al := pieces[o]
		if al == nil {
			t.Fatalf("%s: no pieces", o)
		}
		mk := func() string {
			var b strings.Builder
			if r.Intn(8) > 0 {
				b.WriteString("1")
			}
			for i := r.Intn(5); i > 0; i-- {
				b.WriteString(al[r.Intn(len(al))])
			}
			return b.String()
		}
		bad := 0
		for i := 0; i < n && bad < 5; i++ {
			a, b, c := mk(), mk(), mk()
			ab, bc, ac := Compare(o, a, b), Compare(o, b, c), Compare(o, a, c)
			if ba := Compare(o, b, a); ba != -ab {
				bad++
				t.Errorf("%s: Compare(%q, %q) = %d, reversed %d", o, a, b, ab, ba)
			}
			want, known := 0, false
			switch {
			case ab <= 0 && bc <= 0:
				want, known = min(ab, bc), true
			case ab >= 0 && bc >= 0:
				want, known = max(ab, bc), true
			}
			if known && ac != want {
				bad++
				t.Errorf("%s: %q, %q, %q: a?b %d, b?c %d, but a?c %d", o, a, b, c, ab, bc, ac)
			}
		}
	}
}

// TestReferencePairs runs for test/reference/run.py, which hands it
// pairs the reference tools have ordered: "ordering a b verdict" lines,
// tab separated.
func TestReferencePairs(t *testing.T) {
	path := os.Getenv("SHIRUDO_REFERENCE_PAIRS")
	if path == "" {
		t.Skip("run by test/reference/run.py")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	n, bad := map[string]int{}, map[string]int{}
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 4 || !Known(Ordering(f[0])) {
			t.Fatalf("line %q", line)
		}
		want := map[string]int{"-1": -1, "0": 0, "1": 1}[f[3]]
		n[f[0]]++
		if got := Compare(Ordering(f[0]), f[1], f[2]); got != want {
			if bad[f[0]]++; bad[f[0]] <= 20 {
				t.Errorf("%s: Compare(%q, %q) = %d, the tool says %d", f[0], f[1], f[2], got, want)
			}
		}
	}
	for o, c := range n {
		t.Logf("%s: %d pairs, %d differ", o, c, bad[o])
		if bad[o] > 0 {
			t.Errorf("%s: %d of %d pairs differ from the tool", o, bad[o], c)
		}
	}
}

// Any two strings: no panic, a result in -1..1, the same the other way
// round with the sign turned, and equal to itself.
func FuzzCompare(f *testing.F) {
	for _, c := range loadCases(f) {
		f.Add(string(c.Ordering), c.A, c.B)
	}
	f.Add("rpm", "1.0^", "1.0~")
	f.Add("dpkg", ":", "-")
	f.Add("maven", "1-.a-", "..")
	orderings := Orderings
	f.Fuzz(func(t *testing.T, o, a, b string) {
		if len(a) > 256 || len(b) > 256 {
			return
		}
		ord := Ordering(o)
		if !Known(ord) {
			ord = orderings[len(o)%len(orderings)]
		}
		ab, ba := Compare(ord, a, b), Compare(ord, b, a)
		if ab < -1 || ab > 1 || ab != -ba {
			t.Fatalf("%s: Compare(%q, %q) = %d but reversed %d", ord, a, b, ab, ba)
		}
		if c := Compare(ord, a, a); c != 0 {
			t.Fatalf("%s: Compare(%q, itself) = %d", ord, a, c)
		}
	})
}
