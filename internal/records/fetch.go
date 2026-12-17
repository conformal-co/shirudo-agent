// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package records

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// Fetcher is the only network access of the package. A status other
// than 200 comes back with a nil error.
type Fetcher interface {
	Get(ctx context.Context, url string) (body []byte, status int, err error)
	Post(ctx context.Context, url string, body []byte) ([]byte, int, error)
}

// maxBody is the largest response read: Debian's security tracker is
// about 92 MiB.
const maxBody = 256 << 20

type httpFetcher struct {
	client    *http.Client
	userAgent string
	tries     int
	backoff   time.Duration
	maxWait   time.Duration // the longest a Retry-After is followed
}

// errFinal marks an error another try would not change.
type errFinal struct{ error }

// HTTP is the Fetcher that asks the network: a timeout per request,
// responses up to 256 MiB, and a few more tries after a network error, a
// 5xx or a 429, each after twice the wait of the one before or after
// what the server's Retry-After asks for, up to two minutes. A request
// that cannot be made and a response that is too large are not tried
// again. Requests carry the User-Agent, "shirudo-records" unless given,
// and nothing of the host.
func HTTP(userAgent string) Fetcher {
	if userAgent == "" {
		userAgent = "shirudo-records"
	}
	return &httpFetcher{client: &http.Client{Timeout: 2 * time.Minute}, userAgent: userAgent,
		tries: 4, backoff: time.Second, maxWait: 2 * time.Minute}
}

// retryAfter reads a Retry-After header: seconds, or a date.
func retryAfter(v string, now time.Time) (time.Duration, bool) {
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return time.Duration(n) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0), true
	}
	return 0, false
}

func (h *httpFetcher) Get(ctx context.Context, url string) ([]byte, int, error) {
	return h.do(ctx, http.MethodGet, url, nil)
}

func (h *httpFetcher) Post(ctx context.Context, url string, body []byte) ([]byte, int, error) {
	return h.do(ctx, http.MethodPost, url, body)
}

func (h *httpFetcher) do(ctx context.Context, method, url string, body []byte) ([]byte, int, error) {
	wait := h.backoff
	for try := 1; ; try++ {
		b, status, after, err := h.once(ctx, method, url, body)
		var final errFinal
		again := (err != nil && !errors.As(err, &final)) || status >= 500 || status == http.StatusTooManyRequests
		if !again || try >= h.tries || ctx.Err() != nil {
			if err != nil {
				return nil, 0, fmt.Errorf("%s %s: %v", method, url, err)
			}
			return b, status, nil
		}
		pause := wait
		if d, ok := retryAfter(after, time.Now()); ok {
			pause = min(max(d, wait), h.maxWait)
		}
		select {
		case <-ctx.Done():
			return nil, 0, fmt.Errorf("%s %s: %v", method, url, ctx.Err())
		case <-time.After(pause):
		}
		wait *= 2
	}
}

// once makes one request; after is the response's Retry-After.
func (h *httpFetcher) once(ctx context.Context, method, url string, body []byte) (b []byte, status int, after string, err error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return nil, 0, "", errFinal{err}
	}
	req.Header.Set("User-Agent", h.userAgent)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, 0, "", err
	}
	defer resp.Body.Close()
	b, err = io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, 0, "", err
	}
	if len(b) > maxBody {
		return nil, 0, "", errFinal{fmt.Errorf("response larger than %d MiB", maxBody>>20)}
	}
	return b, resp.StatusCode, resp.Header.Get("Retry-After"), nil
}
