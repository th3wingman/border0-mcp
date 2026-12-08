package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"unicode/utf8"

	"github.com/th3wingman/border0-mcp/internal/b0api"
)

const (
	defaultRecordingBytes = 16000
	maxRecordingBytes     = 64000
	minRecordingBytes     = 16
)

// --- sessions ---

type listSessionsInput struct {
	SocketNames     []string `json:"socket_names,omitempty" jsonschema:"only sessions on these socket names"`
	UserEmails      []string `json:"user_emails,omitempty" jsonschema:"only sessions by these user emails"`
	AuthResult      string   `json:"auth_result,omitempty" jsonschema:"success or denied"`
	StartDateAfter  string   `json:"start_date_after,omitempty" jsonschema:"sessions started after this time (RFC3339)"`
	StartDateBefore string   `json:"start_date_before,omitempty" jsonschema:"sessions started before this time (RFC3339)"`
	Finished        *bool    `json:"finished,omitempty" jsonschema:"true for ended sessions only, false for still-open sessions"`
	IncludeTLS      bool     `json:"include_tls,omitempty" jsonschema:"include TLS sessions (hidden by default; there are very many)"`
	Page            int      `json:"page,omitempty" jsonschema:"page number, starting at 1"`
	PageSize        int      `json:"page_size,omitempty" jsonschema:"results per page before TLS filtering (default 25, max 100)"`
}

type sessionStatsInput struct {
	StatsType   string   `json:"stats_type" jsonschema:"what to group by: locations, sockets or users"`
	SocketNames []string `json:"socket_names,omitempty" jsonschema:"only sessions on these socket names"`
	UserEmails  []string `json:"user_emails,omitempty" jsonschema:"only sessions by these user emails"`
	AuthResult  string   `json:"auth_result,omitempty" jsonschema:"success or denied"`
	StartDate   string   `json:"start_date,omitempty" jsonschema:"window start (RFC3339)"`
	EndDate     string   `json:"end_date,omitempty" jsonschema:"window end (RFC3339)"`
	Finished    *bool    `json:"finished,omitempty" jsonschema:"true for ended sessions only, false for still-open sessions"`
}

func (t *server) listSessions(ctx context.Context, in listSessionsInput) (any, error) {
	if err := validateAuthResult(in.AuthResult); err != nil {
		return nil, err
	}
	q := url.Values{}
	addAll(q, "socket_names", in.SocketNames)
	addAll(q, "user_emails", in.UserEmails)
	setIf(q, "auth_result", in.AuthResult)
	setIf(q, "start_date_after", in.StartDateAfter)
	setIf(q, "start_date_before", in.StartDateBefore)
	if in.Finished != nil {
		q.Set("finished", strconv.FormatBool(*in.Finished))
	}
	pageQuery(q, in.Page, in.PageSize)
	resp, err := t.api.Get(ctx, "/sessions", q)
	if err != nil {
		return nil, err
	}
	body := asMap(resp)
	sessions := []any{}
	hidden := 0
	for _, s := range asList(body["session_logs"]) {
		m := asMap(s)
		if !in.IncludeTLS && m["session_type"] == "tls" {
			hidden++
			continue
		}
		sessions = append(sessions, trimSession(m))
	}
	return map[string]any{
		"sessions":            sessions,
		"hidden_tls_sessions": hidden,
		"pagination":          body["pagination"],
	}, nil
}

func trimSession(s map[string]any) map[string]any {
	out := pick(s, "session_id", "socket_id", "socket_name", "session_type", "user_email", "name",
		"result", "start_time", "end_time", "killed", "client_ip", "country_code", "sshuser",
		"risk_score", "llm_title", "summary", "session_details_url")
	out["recordings"] = recordingRefs(s["recordings"])
	return out
}

// recordingRefs keeps recording ids and types and drops any inline data.
func recordingRefs(v any) []any {
	refs := []any{}
	for _, r := range asList(v) {
		refs = append(refs, pick(asMap(r), "recording_id", "recording_type", "start_time"))
	}
	return refs
}

type getSessionInput struct {
	SocketID  string `json:"socket_id" jsonschema:"socket UUID the session belongs to"`
	SessionID string `json:"session_id" jsonschema:"session UUID"`
}

func (t *server) getSession(ctx context.Context, in getSessionInput) (any, error) {
	if in.SocketID == "" || in.SessionID == "" {
		return nil, fmt.Errorf("socket_id and session_id are required")
	}
	resp, err := t.api.Get(ctx, sessionPath(in.SocketID, in.SessionID), nil)
	if err != nil {
		return nil, err
	}
	s := asMap(resp)
	if s == nil {
		return nil, fmt.Errorf("unexpected response shape for session")
	}
	recs := asList(s["recordings"])
	for i, r := range recs {
		rm := asMap(r)
		if data, ok := rm["data"]; ok {
			delete(rm, "data")
			rm["data_bytes"] = jsonLen(data)
			recs[i] = rm
		}
	}
	return s, nil
}

func sessionPath(socketID, sessionID string) string {
	return "/session/" + url.PathEscape(socketID) + "/" + url.PathEscape(sessionID)
}

func jsonLen(v any) int {
	if s, ok := v.(string); ok {
		return len(s)
	}
	b, _ := json.Marshal(v)
	return len(b)
}

// --- recordings ---

type getSessionRecordingInput struct {
	SocketID    string `json:"socket_id" jsonschema:"socket UUID the session belongs to"`
	SessionID   string `json:"session_id" jsonschema:"session UUID"`
	RecordingID string `json:"recording_id,omitempty" jsonschema:"recording UUID when the session has several"`
	Offset      int    `json:"offset,omitempty" jsonschema:"byte offset (text/raw) or event index (events) to start from; use next_offset from the previous call"`
	MaxBytes    int    `json:"max_bytes,omitempty" jsonschema:"maximum bytes to return (default 16000, max 64000)"`
}

func (t *server) getSessionRecording(ctx context.Context, in getSessionRecordingInput) (any, error) {
	if in.SocketID == "" || in.SessionID == "" {
		return nil, fmt.Errorf("socket_id and session_id are required")
	}
	if in.Offset < 0 {
		return nil, fmt.Errorf("offset must be >= 0")
	}
	maxBytes := in.MaxBytes
	switch {
	case maxBytes <= 0:
		maxBytes = defaultRecordingBytes
	case maxBytes > maxRecordingBytes:
		maxBytes = maxRecordingBytes
	case maxBytes < minRecordingBytes:
		maxBytes = minRecordingBytes
	}
	path := sessionPath(in.SocketID, in.SessionID) + "/session_log"
	q := url.Values{"format": {"text"}}
	setIf(q, "recording_id", in.RecordingID)
	format := "text"
	data, err := t.api.Get(ctx, path, q)
	if isNotFound(err) {
		// Some recording types (e.g. database query logs) have no text rendering.
		q.Del("format")
		format = "raw"
		data, err = t.api.Get(ctx, path, q)
	}
	if err != nil {
		return nil, err
	}
	return pageRecording(data, format, in.Offset, maxBytes)
}

// pageRecording slices a recording response into one page.
//
// Recognized shapes: {"session_log": "<text>"}, {"events": [...]}, a bare JSON
// string (raw recording data), and an empty object (no recording content).
func pageRecording(data any, format string, offset, maxBytes int) (any, error) {
	if m, ok := data.(map[string]any); ok {
		if evs, ok := m["events"].([]any); ok {
			return pageEvents(evs, format, offset, maxBytes)
		}
		if text, ok := m["session_log"].(string); ok {
			return pageText("text", format, text, offset, maxBytes)
		}
		if len(m) == 0 {
			return pageText("empty", format, "", offset, maxBytes)
		}
	}
	if text, ok := data.(string); ok {
		return pageText("raw", format, text, offset, maxBytes)
	}
	b, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	return pageText("raw", format, string(b), offset, maxBytes)
}

func pageText(kind, format, text string, offset, maxBytes int) (any, error) {
	total := len(text)
	if offset > total {
		return nil, fmt.Errorf("offset %d is beyond the end of the recording (%d bytes)", offset, total)
	}
	start := offset
	for start < total && !utf8.RuneStart(text[start]) {
		start++
	}
	end := min(start+maxBytes, total)
	for end > start && end < total && !utf8.RuneStart(text[end]) {
		end--
	}
	var next any
	if end < total {
		next = end
	}
	return map[string]any{
		"kind": kind, "format": format, "total_bytes": total,
		"offset": start, "returned": end - start, "next_offset": next,
		"content": text[start:end],
	}, nil
}

func pageEvents(events []any, format string, offset, maxBytes int) (any, error) {
	total := len(events)
	if offset > total {
		return nil, fmt.Errorf("offset %d is beyond the last event index (%d events)", offset, total)
	}
	page := []any{}
	used := 0
	i := offset
	for ; i < total; i++ {
		size := jsonLen(events[i]) + 1
		// Always return at least one event so paging makes progress.
		if len(page) > 0 && used+size > maxBytes {
			break
		}
		page = append(page, events[i])
		used += size
	}
	var next any
	if i < total {
		next = i
	}
	return map[string]any{
		"kind": "events", "format": format, "total_events": total,
		"offset": offset, "returned": len(page), "next_offset": next,
		"content": page,
	}, nil
}

// --- stats ---

func (t *server) sessionStats(ctx context.Context, in sessionStatsInput) (any, error) {
	switch in.StatsType {
	case "locations", "sockets", "users":
	default:
		return nil, fmt.Errorf("stats_type must be one of locations, sockets, users; got %q", in.StatsType)
	}
	if err := validateAuthResult(in.AuthResult); err != nil {
		return nil, err
	}
	q := url.Values{}
	addAll(q, "socket_names", in.SocketNames)
	addAll(q, "user_emails", in.UserEmails)
	setIf(q, "auth_result", in.AuthResult)
	setIf(q, "start_date", in.StartDate)
	setIf(q, "end_date", in.EndDate)
	if in.Finished != nil {
		q.Set("finished", strconv.FormatBool(*in.Finished))
	}
	return t.api.Get(ctx, "/sessions/stats/"+in.StatsType, q)
}

func isNotFound(err error) bool {
	var apiErr *b0api.Error
	return errors.As(err, &apiErr) && apiErr.Status == 404
}
