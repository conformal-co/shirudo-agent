// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package apply

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/conformal-co/shirudo-agent/internal/match"
)

// Step is one change Converge made, or tried to.
type Step struct {
	Action
	Ref string
	Err error
	// Restored is set for a replace that failed and put back the build
	// it was to replace; RestoreErr when that failed too.
	Restored   bool
	RestoreErr error
}

// Line is the step as one line of the journal: "install exec-guard
// 2.0.1 (audit): ok", "replace cve-2024-14040 1.0.0 -> 1.1.0: ok".
func (s Step) Line() string {
	verb := s.Action.Action
	if verb == ActUnload {
		verb = "remove"
	}
	from, to := ShortVersion(s.From), ShortVersion(s.To)
	line := verb + " " + s.Package + " "
	switch {
	case s.Action.Action == ActInstall:
		line += to
	case s.Action.Action == ActUnload:
		line += from
	case from == to:
		line += to
	default:
		line = "upgrade " + s.Package + " " + from + " -> " + to
	}
	why := s.Short
	if why == "" && !strings.HasPrefix(s.Reason, "version ") {
		why = s.Reason
	}
	if why != "" && why != match.Enforce {
		line += " (" + why + ")"
	}
	switch {
	case s.Err == nil:
		line += ": ok"
	case s.Restored:
		line += fmt.Sprintf(": %v; %s is back", s.Err, from)
	case s.RestoreErr != nil:
		line += fmt.Sprintf(": %v; %s could not be put back: %v", s.Err, from, s.RestoreErr)
	default:
		line += fmt.Sprintf(": %v", s.Err)
	}
	return line
}

// Converger takes shirudo from what is installed to the plan, with
// upstream's commands, as the removed `shirudo apply` did:
//
//   - nothing is removed for a build before that build is fetched and
//     its digests checked (Prefetch), so a registry out of reach leaves
//     what is loaded as it is;
//   - a replace is an uninstall and an install (bpm installs a name
//     once and `bpm upgrade` skips what was installed by reference); when
//     the install fails, the build it replaced is installed again,
//     unless the signed index withdrew it;
//   - an install is checked in `bpm list`: the name at the tag asked for;
//   - one journal line per change (Log); a pass that changes nothing
//     says nothing, and the next pass does the same.
type Converger struct {
	Shirudo Shirudo
	// Ref is the oci:// reference of a package's build by its tag.
	Ref func(pkg, tag string) string
	// Prefetch fetches and checks a build before anything is removed for
	// it; nil checks nothing.
	Prefetch func(ctx context.Context, pkg, tag, digest string) error
	Log      func(line string)
}

// order: loaders are installed before what requires them and unloaded
// after it; within that, installs and replaces before unloads, by name.
func order(actions []Action) []Action {
	rank := func(a Action) int {
		switch {
		case a.Action != ActUnload && a.Loader:
			return 0
		case a.Action != ActUnload:
			return 1
		case !a.Loader:
			return 2
		}
		return 3
	}
	out := slices.Clone(actions)
	slices.SortStableFunc(out, func(a, b Action) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.Package, b.Package))
	})
	return out
}

// Run makes the plan's changes; failed are the packages that did not
// reach their state, which the next pass tries again. A change that has
// begun runs to its end (Exec); once ctx is done (the agent told to
// stop) no other one begins, and those are left for the next pass.
func (c *Converger) Run(ctx context.Context, p *Plan) (steps []Step, failed map[string]bool) {
	failed = map[string]bool{}
	for _, a := range order(p.Actions) {
		if ctx.Err() != nil {
			failed[a.Package] = true
			continue
		}
		s := c.step(ctx, a)
		if s.Err != nil {
			failed[a.Package] = true
		}
		if c.Log != nil {
			c.Log(s.Line())
		}
		steps = append(steps, s)
	}
	return steps, failed
}

func (c *Converger) step(ctx context.Context, a Action) Step {
	s := Step{Action: a}
	if a.Action != ActUnload {
		s.Ref = c.Ref(a.Package, a.To)
		if c.Prefetch != nil {
			if err := c.Prefetch(ctx, a.Package, a.To, a.Digest); err != nil {
				s.Err = fmt.Errorf("not fetched, nothing changed: %w", err)
				return s
			}
		}
	}
	// From here the change runs to its end, the check of bpm's list and
	// a restore included, whatever ctx says now.
	ctx = context.WithoutCancel(ctx)
	switch a.Action {
	case ActInstall:
		s.Err = c.install(ctx, a.Package, s.Ref, a.To)
	case ActUnload:
		s.Err = c.Shirudo.Uninstall(ctx, a.Package)
	case ActReplace:
		if err := c.Shirudo.Uninstall(ctx, a.Package); err != nil {
			s.Err = err
			return s
		}
		s.Err = c.install(ctx, a.Package, s.Ref, a.To)
		if s.Err != nil && a.From != "" && !a.Withdrawn {
			// What it replaced goes back, also when the new one is half
			// there: bpm installs a name once.
			_ = c.Shirudo.Uninstall(ctx, a.Package)
			s.RestoreErr = c.install(ctx, a.Package, c.Ref(a.Package, a.From), a.From)
			s.Restored = s.RestoreErr == nil
		}
	default:
		s.Err = fmt.Errorf("unknown action %q", a.Action)
	}
	return s
}

// install installs and checks that bpm lists the package at the tag:
// bpm's install answers 0 for a name it already has, whatever its build.
func (c *Converger) install(ctx context.Context, pkg, ref, tag string) error {
	if err := c.Shirudo.Install(ctx, ref); err != nil {
		return err
	}
	list, err := c.Shirudo.List(ctx)
	if err != nil {
		return err
	}
	for _, i := range list {
		if i.Name == pkg {
			if i.Version != tag || i.Source != Direct {
				return fmt.Errorf("bpm lists %s at %s from %s, not %s", pkg, i.Version, i.Source, tag)
			}
			return nil
		}
	}
	return fmt.Errorf("bpm install %s answered 0 and does not list %s", ref, pkg)
}
