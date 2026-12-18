// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/apply"
	"github.com/conformal-co/shirudo-agent/internal/collect"
	"github.com/conformal-co/shirudo-agent/internal/feed"
	"github.com/conformal-co/shirudo-agent/internal/policy"
	"github.com/conformal-co/shirudo-agent/internal/printable"
)

func init() {
	commands["run"] = command{cmdRun, "apply again whenever something changes (the service)"}
}

// floor is the least time between two passes that nobody asked for.
const floor = time.Minute

// runner is the state of `shirudo-agent run` between two looks.
type runner struct {
	o   *options
	sh  apply.Shirudo
	log *log.Logger
	// source is the registry, made from the policy when nil (the tests
	// set it).
	source func(policy.Policy) (*feed.Source, error)

	// What the last look saw; a difference is a reason for a pass.
	seen, containers, decisions string
	policyTime                  time.Time
	started                     bool

	// pending is why a pass is due. It stays until a pass has run: a
	// reason that comes before the floor allows a pass is not lost.
	pending string
	// urgent passes do not wait for the floor: the operator asked.
	urgent bool
	// force asks the registry whatever its wait says: at start, so that
	// a restart of the service sees what the registry has now, and on
	// SIGHUP. The entry point is asked for with the digest the view
	// holds, so a registry with nothing new answers with no document.
	force bool

	lastRun time.Time
	failed  int // passes in a row that did not reach their state
	// reconcileErr is the last failure of upatch reconcile, "" for none.
	reconcileErr string

	// fetchErr is the last failure to read or write the view, "" for
	// none: logged once while it stays the same.
	fetchErr string

	// The probes, which the tests replace.
	seenDigest     func(context.Context) string
	listContainers func() string
}

func newRunner(o *options, sh apply.Shirudo, logger *log.Logger) *runner {
	return &runner{o: o, sh: sh, log: logger, force: true,
		seenDigest:     func(ctx context.Context) string { return seenDigest(ctx, o.shirudo) },
		listContainers: func() string { return strings.Join(collect.Containers(), " ") }}
}

func (r *runner) want(reason string, urgent bool) {
	r.pending, r.urgent = reason, r.urgent || urgent
}

// fetch brings the view of the registry up to date when its wait is
// over: the entry point, the indexes of the packages and the records,
// each verified. It runs without the state's lock; the view is a file
// of its own, which only this loop writes.
func (r *runner) fetch(ctx context.Context, pol policy.Policy) error {
	view, err := feed.Load(r.o.view)
	if err != nil {
		return fmt.Errorf("registry view %s: %w", r.o.view, err)
	}
	if view.Rebuilt != "" {
		r.log.Print(view.Rebuilt)
		r.force = true
	}
	mk := r.source
	if mk == nil {
		mk = source
	}
	src, err := mk(pol)
	if err != nil {
		return err
	}
	force := r.force
	r.force = false
	if !force && !src.Due(view) {
		return nil
	}
	changed, ferr := src.Sync(ctx, view, r.installedTags(ctx))
	if ferr != nil {
		r.log.Printf("registry %s: %v; asked again in %s", pol.Registry, ferr, time.Until(view.NotBefore).Round(time.Second))
	}
	if err := view.Save(r.o.view); err != nil {
		return fmt.Errorf("registry view %s: %w", r.o.view, err)
	}
	if changed {
		r.want("new documents of the registry", false)
	}
	return nil
}

func (r *runner) installedTags(ctx context.Context) map[string][]string {
	installed := map[string][]string{}
	if list, err := r.sh.List(ctx); err == nil {
		for _, i := range list {
			installed[i.Name] = append(installed[i.Name], i.Version)
		}
	}
	return installed
}

// look finds the reasons for a pass: something the host or the
// operator changed since the last look.
func (r *runner) look(ctx context.Context, pol policy.Policy) error {
	if !r.started {
		r.started = true
		r.want("start", false)
		r.seen, r.containers = r.seenDigest(ctx), r.listContainers()
		if r.containers != "" {
			r.reconcile(ctx)
		}
		if fi, err := os.Stat(r.o.policy); err == nil {
			r.policyTime = fi.ModTime()
		}
	}
	if seen := r.seenDigest(ctx); seen != r.seen {
		r.seen = seen
		r.want("new executables seen", false)
	}
	// A container that starts or stops changes what the host needs:
	// at boot the service is up before the container engine is.
	if c := r.listContainers(); c != r.containers {
		if started(r.containers, c) {
			r.reconcile(ctx)
		}
		r.containers = c
		r.want("containers changed", false)
	}
	if fi, err := os.Stat(r.o.policy); err == nil && !fi.ModTime().Equal(r.policyTime) {
		r.policyTime = fi.ModTime()
		r.want("policy changed", true)
	}
	st, err := apply.LoadState(r.o.state)
	switch {
	case errors.Is(err, apply.ErrStateDamaged):
		// The pass holds and says why (applyOnce).
		st = &apply.State{Packages: map[string]*apply.PackageState{}}
	case err != nil:
		return fmt.Errorf("state %s: %w", r.o.state, err)
	}
	if auditPeriodEnded(st, pol.PromoteAfter, r.lastRun, r.o.now()) {
		r.want("audit period over", false)
	}
	if d := st.Decisions(); d != r.decisions {
		if r.decisions != "" {
			r.want("approval or denial", true)
		}
		r.decisions = d
	}
	switch since := r.o.now().Sub(r.lastRun); {
	case r.pending != "":
	case since >= pol.Interval:
		r.want("timer", false)
	case r.failed > 0 && since >= retryAfter(r.failed, pol.Interval):
		// A pass that failed, with the registry out of reach at boot for
		// one, is not left until the timer.
		r.want("retry", false)
	}
	return nil
}

// step is one look and, when there is a reason and the floor allows
// it, one pass. ran is whether a pass ran; the error is the pass's, or
// what kept the look from happening.
func (r *runner) step(ctx context.Context) (ran bool, err error) {
	// Without a policy that can be read nothing is fetched and nothing
	// is decided: its defaults name a registry the operator may have
	// replaced by a mirror.
	pol, err := policy.Load(r.o.policy)
	if err != nil {
		return false, fmt.Errorf("policy %s: %w", r.o.policy, err)
	}
	// A view that cannot be fetched or kept leaves the pass to decide
	// from the view there is, and it says why, once.
	msg := ""
	if err := r.fetch(ctx, pol); err != nil {
		msg = err.Error()
	}
	if msg != "" && msg != r.fetchErr {
		r.log.Print(msg)
	}
	r.fetchErr = msg
	if err := r.look(ctx, pol); err != nil {
		return false, err
	}
	if r.pending == "" || (!r.urgent && r.o.now().Sub(r.lastRun) < floor) {
		return false, nil
	}
	r.log.Printf("run (%s)", r.pending)
	r.pending, r.urgent = "", false
	r.o.inventory, r.o.live = true, r.seen != ""
	r.o.quietHold = true
	err = r.o.applyOnce(ctx, r.sh, false, logWriter{r.log})
	var held *heldError
	if errors.As(err, &held) {
		// Said once by the pass; not a failure to retry.
		r.lastRun = r.o.now()
		return true, nil
	}
	if err != nil {
		r.failed++
	} else {
		r.failed = 0
	}
	r.lastRun = r.o.now()
	return true, err
}

// cmdRun converges on a timer (the policy's interval), when the catalog
// or the records change, when a container starts or stops and when the
// inventory-live upatch has seen a new executable or library, whichever
// comes first; at most one pass a minute, unless the operator asked.
// The registry is asked at start and once an interval. A pass that fails
// is tried again after a minute, two, four, up to fifteen.
func cmdRun(args []string) int {
	o, poll, once := runOptions()
	if err := o.parse(args); err != nil {
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	logger := log.New(printable.Writer(os.Stderr), "", 0)
	// Its first pass asks the registry (newRunner): a restart of the
	// service, or a timer unit's one pass, works from what the registry
	// has now, not from what an earlier run fetched.
	r := newRunner(o, shirudoExec(o), logger)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	for {
		_, err := r.step(ctx)
		if err != nil && !said(err) {
			logger.Printf("%v", err)
		}
		if *once {
			if err != nil {
				return 1
			}
			return 0
		}
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(*poll):
		case <-hup:
			r.force = true
			r.want("SIGHUP", true)
		}
	}
}

// runOptions are run's flags.
func runOptions() (o *options, poll *time.Duration, once *bool) {
	o = newOptions("run")
	poll = o.fs.Duration("poll", time.Minute, "how often to look at the host: containers, new executables, approvals, the policy")
	once = o.fs.Bool("once", false, "one pass, then exit with its status (for a timer unit)")
	return o, poll, once
}

// retryAfter is how long after the failed-th failed pass in a row the
// next one is tried: a minute, then twice as long each time, at most a
// quarter of an hour and never longer than the timer.
func retryAfter(failed int, interval time.Duration) time.Duration {
	d := time.Minute
	for i := 1; i < failed && d < 15*time.Minute; i++ {
		d *= 2
	}
	return min(d, 15*time.Minute, interval)
}

// auditPeriodEnded: a package's audit period has been observed to its
// end since the last run, so the promotion is decided now rather than
// at the next timer.
func auditPeriodEnded(st *apply.State, after time.Duration, lastRun, now time.Time) bool {
	for _, p := range st.Packages {
		if !p.Managed || p.Mode != "audit" || p.LastRead.IsZero() || !p.Promoted.IsZero() {
			continue
		}
		end := p.LastRead.Add(after - p.Observed)
		if !now.Before(end) && lastRun.Before(end) {
			return true
		}
	}
	return false
}

// started is whether now lists a container that was not in before.
func started(before, now string) bool {
	had := map[string]bool{}
	for _, id := range strings.Fields(before) {
		had[id] = true
	}
	for _, id := range strings.Fields(now) {
		if !had[id] {
			return true
		}
	}
	return false
}

// reconcile has shirudo attach its loaded upatches to a container that
// started: a uprobe bound to a file's content waits for that file until
// a reconcile pass finds it, and until then the container's processes
// run without it. A failure, an older shirudo without the command among
// them, is only logged, once while it stays the same: the next container
// start tries again, and so does shirudo's own timer where its profile
// has one (the stock-kernel profile has none).
func (r *runner) reconcile(ctx context.Context) {
	err := r.sh.Reconcile(ctx)
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg != "" && msg != r.reconcileErr {
		r.log.Printf("%s; tried again at the next container start", msg)
	}
	r.reconcileErr = msg
}

type logWriter struct{ l *log.Logger }

func (w logWriter) Write(b []byte) (int, error) {
	w.l.Print(string(b))
	return len(b), nil
}
