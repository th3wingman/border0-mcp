// Package b0api is a minimal client for the Border0 REST API.
//
// The border0-go client does not export its generic request method, so this
// package uses net/http directly. Only GET is retried.
package b0api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/th3wingman/border0-mcp/internal/redact"
)

const maxBodyBytes = 32 << 20

// Client issues authenticated requests against the Border0 API.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
	// retryWait is the base backoff between retries of 429/5xx responses.
	retryWait time.Duration
}

// New returns a Client for baseURL (e.g. https://api.border0.com/api/v1).
func New(baseURL, token string) *Client {
	return &Client{
		baseURL:   strings.TrimRight(baseURL, "/"),
		token:     token,
		http:      &http.Client{Timeout: 30 * time.Second},
		retryWait: 500 * time.Millisecond,
	}
}

// Error is a non-2xx API response. Message is the full text; Error shortens it.
type Error struct {
	Status  int
	Message string
}

// maxErrorText is the length above which Error truncates the API's message.
const maxErrorText = 300

func (e *Error) Error() string {
	// Redact first: a secret cut in half would no longer be recognised.
	msg, _ := redact.Value(e.Message).(string)
	if len(msg) > maxErrorText {
		msg = strings.ToValidUTF8(msg[:maxErrorText], "") + "..."
	}
	return fmt.Sprintf("Border0 API error: HTTP %d: %s", e.Status, msg)
}

// Get requests path (starting with "/") with the given query and decodes the
// JSON response into generic Go values (map[string]any, []any, ...).
// Responses that are not 2xx are returned as *Error. 429 and 5xx responses are
// retried twice.
func (c *Client) Get(ctx context.Context, path string, query url.Values) (any, error) {
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(c.retryWait * time.Duration(attempt)):
			}
		}
		out, retry, err := c.do(ctx, http.MethodGet, u, nil)
		if err == nil {
			return out, nil
		}
		lastErr = err
		if !retry {
			break
		}
	}
	return nil, lastErr
}

// Send performs a POST, PUT or DELETE with an optional JSON body and decodes
// the JSON response (an empty response body yields an empty object). It never
// retries: these requests are not safe to repeat.
func (c *Client) Send(ctx context.Context, method, path string, body any) (any, error) {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodDelete:
	default:
		return nil, fmt.Errorf("unsupported method %q", method)
	}
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encoding request body: %w", err)
		}
		payload = b
	}
	out, _, err := c.do(ctx, method, c.baseURL+path, payload)
	return out, err
}

func (c *Client) do(ctx context.Context, method, u string, payload []byte) (out any, retry bool, err error) {
	var reqBody io.Reader
	if payload != nil {
		reqBody = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reqBody)
	if err != nil {
		return nil, false, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		// Do not include the URL-bearing wrapper text beyond the cause.
		return nil, ctx.Err() == nil, fmt.Errorf("Border0 API request failed: %w", unwrapURLError(err))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return nil, true, fmt.Errorf("Border0 API response read failed: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		retry = resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return nil, retry, &Error{Status: resp.StatusCode, Message: errorMessage(body)}
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return map[string]any{}, false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return nil, false, fmt.Errorf("Border0 API returned invalid JSON (HTTP %d): %w", resp.StatusCode, err)
	}
	return out, false, nil
}

func unwrapURLError(err error) error {
	if ue, ok := err.(*url.Error); ok {
		return ue.Err
	}
	return err
}

// errorMessage extracts the API's error text from a JSON error body, falling
// back to the body itself.
func errorMessage(body []byte) string {
	var e struct {
		ErrorMessage string `json:"error_message"`
		Message      string `json:"message"`
		Error        string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil {
		for _, m := range []string{e.ErrorMessage, e.Message, e.Error} {
			if m != "" {
				return m
			}
		}
	}
	s := strings.TrimSpace(string(body))
	if s == "" || s == "{}" {
		return "no error message in response body"
	}
	return s
}
