// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package predicate

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/version"
)

func TestIntervals(t *testing.T) {
	for _, c := range []struct {
		name   string
		events []Event
		want   []Range
	}{
		{"pairs in order",
			[]Event{{Introduced: "8.0.0"}, {Fixed: "10.1.8"}, {Introduced: "10.2.0"}, {Fixed: "10.2.2"}, {Introduced: "11"}},
			[]Range{{Introduced: "8.0.0", Fixed: "10.1.8"}, {Introduced: "10.2.0", Fixed: "10.2.2"}, {Introduced: "11"}}},
		{"last_affected", []Event{{Introduced: "0"}, {LastAffected: "1.4"}}, []Range{{Introduced: "0", LastAffected: "1.4"}}},
		{"a fix alone opens nothing", []Event{{Fixed: "1"}}, nil},
		{"not affected", []Event{{Introduced: "0"}, {Fixed: "0"}}, []Range{{Introduced: "0", Fixed: "0"}}},
		{"the introduced events first",
			[]Event{{Introduced: "0"}, {Introduced: "2.0"}, {Fixed: "1.5"}, {Fixed: "2.3"}},
			[]Range{{Introduced: "0", Fixed: "1.5"}, {Introduced: "2.0", Fixed: "2.3"}}},
		{"the fix first", []Event{{Fixed: "1.5"}, {Introduced: "0"}}, []Range{{Introduced: "0", Fixed: "1.5"}}},
		{"by the ordering, not as text",
			[]Event{{Introduced: "10.0"}, {Fixed: "10.2"}, {Introduced: "9.0"}, {Fixed: "9.5"}},
			[]Range{{Introduced: "9.0", Fixed: "9.5"}, {Introduced: "10.0", Fixed: "10.2"}}},
		{"fixed and introduced again at one version",
			[]Event{{Introduced: "2.0"}, {Introduced: "0"}, {Fixed: "2.0"}, {Fixed: "3.0"}},
			[]Range{{Introduced: "0", Fixed: "2.0"}, {Introduced: "2.0", Fixed: "3.0"}}},
		{"one version", []Event{{LastAffected: "1.4"}, {Introduced: "1.4"}}, []Range{{Introduced: "1.4", LastAffected: "1.4"}}},
		{"a second introduced inside a range", []Event{{Introduced: "0"}, {Introduced: "1.0"}, {Fixed: "2.0"}},
			[]Range{{Introduced: "0", Fixed: "2.0"}}},
		{"a limit ends an open range", []Event{{Introduced: "1.0"}, {Limit: "3"}}, []Range{{Introduced: "1.0", Fixed: "3"}}},
		{"a limit past the fix", []Event{{Introduced: "0"}, {Fixed: "1.5"}, {Limit: "3"}}, []Range{{Introduced: "0", Fixed: "1.5"}}},
		{"a limit before the fix", []Event{{Introduced: "0"}, {Fixed: "1.5"}, {Limit: "1.2"}}, []Range{{Introduced: "0", Fixed: "1.2"}}},
		{"a limit at the last affected", []Event{{Introduced: "0"}, {LastAffected: "1.5"}, {Limit: "1.5"}}, []Range{{Introduced: "0", Fixed: "1.5"}}},
		{"a limit before a range", []Event{{Introduced: "0"}, {Fixed: "1.5"}, {Introduced: "4"}, {Limit: "3"}},
			[]Range{{Introduced: "0", Fixed: "1.5"}}},
		{"no limit", []Event{{Introduced: "1.0"}, {Limit: "*"}}, []Range{{Introduced: "1.0"}}},
	} {
		got := intervals(version.PEP440, c.events)
		if len(got) == 0 {
			got = nil
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: intervals = %+v, want %+v", c.name, got, c.want)
		}
	}
}

// A record whose events are not in order is read as its sorted events
// say: the second range is not lost.
func TestUnsortedEvents(t *testing.T) {
	r, err := ParseRecord([]byte(`{"id":"X","affected":[
	 {"package":{"ecosystem":"PyPI","name":"foo"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"introduced":"2.0"},{"fixed":"1.5"},{"fixed":"2.3"}]}]},
	 {"package":{"ecosystem":"PyPI","name":"bar"},"ranges":[{"type":"ECOSYSTEM","events":[{"fixed":"1.5"},{"introduced":"0"}]}]},
	 {"package":{"ecosystem":"PyPI","name":"baz"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"limit":"3"}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		purl string
		want bool
	}{
		{"pkg:pypi/foo@1.0", true}, {"pkg:pypi/foo@1.5", false}, {"pkg:pypi/foo@2.1", true}, {"pkg:pypi/foo@2.3", false},
		{"pkg:pypi/bar@1.0", true}, {"pkg:pypi/bar@1.5", false},
		{"pkg:pypi/baz@2.9", true}, {"pkg:pypi/baz@3.0", false},
	} {
		res := Resolve(r.Predicates(), component.Component{IDs: []component.PURL{component.MustPURL(c.purl)}})
		if !res.Named() || res.Holds() != c.want {
			t.Errorf("%s: named %v holds %v, want %v", c.purl, res.Named(), res.Holds(), c.want)
		}
	}
}

type eventsCase struct {
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	Events   []Event `json:"events"`
	Ranges   []Range `json:"ranges"`
	Rejected bool    `json:"rejected"`
}

// The shared cases: what a reader makes of a range's events, and
// whether a record being written may carry them as they are.
func TestEventsCases(t *testing.T) {
	b, err := os.ReadFile("../../testdata/match-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Events []eventsCase `json:"events"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Events) < 8 {
		t.Fatalf("%d cases", len(doc.Events))
	}
	for _, c := range doc.Events {
		got := intervals(version.ForType(c.Type), c.Events)
		if len(got) == 0 && len(c.Ranges) == 0 {
			got = c.Ranges
		}
		if !reflect.DeepEqual(got, c.Ranges) {
			t.Errorf("%s: intervals = %+v, want %+v", c.Name, got, c.Ranges)
		}
		var plain []Range
		for _, e := range c.Events {
			plain = append(plain, Range{Introduced: e.Introduced, Fixed: e.Fixed, LastAffected: e.LastAffected})
		}
		if err := CheckEvents(c.Type, plain); (err != nil) != c.Rejected {
			t.Errorf("%s: CheckEvents = %v, rejected wanted %v", c.Name, err, c.Rejected)
		}
	}
}

func TestCheckEvents(t *testing.T) {
	for _, c := range []struct {
		typ    string
		events []Range
		want   string // "" accepted, or a part of the error
	}{
		{"pypi", []Range{{Introduced: "0"}, {Fixed: "1.5"}}, ""},
		{"pypi", []Range{{Introduced: "0"}}, ""},
		{"pypi", []Range{{Introduced: "0"}, {Fixed: "0"}}, ""},
		{"pypi", []Range{{Introduced: "1.4"}, {LastAffected: "1.4"}}, ""},
		{"generic", []Range{{Introduced: "1.5.13"}, {Fixed: "1.26.2"}, {Introduced: "1.27.0"}, {Fixed: "1.27.1"}}, ""},
		{"generic", []Range{{Introduced: "3.7"}, {Fixed: "3.7.37"}, {Introduced: "3.8"}, {Fixed: "3.8.37"}, {Introduced: "3.9"}}, ""},
		{"pypi", []Range{{Introduced: "0"}, {Fixed: "2.0"}, {Introduced: "2.0"}, {Fixed: "3.0"}}, ""},
		{"pypi", nil, "without events"},
		{"pypi", []Range{{Fixed: "1.5"}, {Introduced: "0"}}, "want an introduced event"},
		{"pypi", []Range{{Introduced: "0"}, {Introduced: "2.0"}, {Fixed: "1.5"}, {Fixed: "2.3"}}, "follows introduced 0"},
		{"pypi", []Range{{Introduced: "2.0"}, {Fixed: "2.3"}, {Introduced: "0"}, {Fixed: "1.5"}}, "overlap or are not sorted"},
		{"pypi", []Range{{Introduced: "0"}, {Fixed: "2.0"}, {Introduced: "1.5"}, {Fixed: "3.0"}}, "overlap or are not sorted"},
		{"pypi", []Range{{Introduced: "0"}, {LastAffected: "2.0"}, {Introduced: "2.0"}, {Fixed: "3.0"}}, "overlap or are not sorted"},
		{"pypi", []Range{{Introduced: "2.0"}, {Fixed: "1.0"}}, "empty or not sorted"},
		{"pypi", []Range{{Introduced: "2.0"}, {Fixed: "2.0"}}, "empty or not sorted"},
		{"pypi", []Range{{Introduced: "0"}, {Fixed: "1.0", LastAffected: "1.0"}}, "one of fixed and last_affected"},
		{"pypi", []Range{{Introduced: "0"}, {}}, "one of fixed and last_affected"},
		{"pypi", []Range{{Introduced: "0", Fixed: "1.0"}}, "want an introduced event"},
		// 10.0 is after 9.5 as a version and before it as text.
		{"generic", []Range{{Introduced: "9.0"}, {Fixed: "9.5"}, {Introduced: "10.0"}, {Fixed: "10.2"}}, ""},
		{"generic", []Range{{Introduced: "10.0"}, {Fixed: "10.2"}, {Introduced: "9.0"}, {Fixed: "9.5"}}, "overlap or are not sorted"},
	} {
		err := CheckEvents(c.typ, c.events)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%+v: %v", c.events, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%+v: error %v, want one with %q", c.events, err, c.want)
		}
	}
}
