package b0api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// serve returns a client for a server that answers with the given statuses in
// turn, repeating the last one, and a counter of the requests it received.
func serve(t *testing.T, body string, statuses ...int) (*Client, *int) {
	t.Helper()
	n := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(statuses[min(n, len(statuses)-1)])
		n++
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	c := New(ts.URL+"/", "tok")
	c.retryWait = time.Millisecond
	return c, &n
}

func TestGetRetriesOnlyTemporaryErrors(t *testing.T) {
	for _, tc := range []struct {
		statuses []int
		calls    int
		ok       bool
	}{
		{[]int{500, 429, 200}, 3, true},
		{[]int{503}, 3, false},
		{[]int{404}, 1, false},
	} {
		c, n := serve(t, `{"a":1}`, tc.statuses...)
		_, err := c.Get(context.Background(), "/x", nil)
		if *n != tc.calls || (err == nil) != tc.ok {
			t.Errorf("%v: %d calls, err %v", tc.statuses, *n, err)
		}
	}
}

func TestSendNeverRetries(t *testing.T) {
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		c, n := serve(t, `{}`, 500)
		if _, err := c.Send(context.Background(), m, "/x", nil); err == nil || *n != 1 {
			t.Errorf("%s: %d calls, err %v", m, *n, err)
		}
	}
	c, n := serve(t, `{}`, 200)
	if _, err := c.Send(context.Background(), http.MethodPatch, "/x", nil); err == nil || *n != 0 {
		t.Errorf("PATCH: %d calls, err %v", *n, err)
	}
}

func TestResponseBodies(t *testing.T) {
	c, _ := serve(t, "  ", 200)
	if out, err := c.Get(context.Background(), "/x", nil); err != nil || len(out.(map[string]any)) != 0 {
		t.Errorf("empty body: %v, %v", out, err)
	}
	c, _ = serve(t, "<html>", 200)
	if _, err := c.Get(context.Background(), "/x", nil); err == nil || !strings.Contains(err.Error(), "invalid JSON") {
		t.Errorf("HTML body: %v", err)
	}
}

func TestErrorText(t *testing.T) {
	for body, want := range map[string]string{
		`{"error_message":"a","message":"b"}`: "HTTP 400: a",
		`{"message":"b"}`:                     "HTTP 400: b",
		`plain`:                               "HTTP 400: plain",
		`{}`:                                  "HTTP 400: no error message",
	} {
		c, _ := serve(t, body, 400)
		if _, err := c.Get(context.Background(), "/x", nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}
}

// Credentials are redacted before the message is shortened, so that the cut
// cannot leave half of one behind.
func TestErrorRedactsBeforeTruncating(t *testing.T) {
	e := &Error{Status: 400, Message: strings.Repeat("x", 280) + " https://user:hunter2-hunter2-hunter2@host/"}
	if s := e.Error(); strings.Contains(s, "hunter") || !strings.HasSuffix(s, "...") {
		t.Errorf("got %s", s)
	}
}

func TestTransportErrorHidesURL(t *testing.T) {
	c := New("http://127.0.0.1:1", "tok")
	_, err := c.Send(context.Background(), http.MethodPost, "/secret-path", nil)
	var ae *Error
	if err == nil || errors.As(err, &ae) || strings.Contains(err.Error(), "secret-path") {
		t.Errorf("got %v", err)
	}
}
