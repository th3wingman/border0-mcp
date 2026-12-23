// Package tools defines the Border0 MCP tools.
package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/th3wingman/border0-mcp/internal/redact"
)

// API is the part of the Border0 API client the tools need.
type API interface {
	Get(ctx context.Context, path string, query url.Values) (any, error)
	Send(ctx context.Context, method, path string, body any) (any, error)
}

// Config controls which tools are registered and where secrets come from.
type Config struct {
	// EnableWrites registers the sandbox tools and socket/connector create and update.
	EnableWrites bool
	// EnableDeletes registers socket and connector deletion.
	EnableDeletes bool
	// EnableIAM registers service account writes and token creation/deletion.
	EnableIAM bool
	// ProtectedNames lists socket, connector and service account names or ids
	// that no tool may change. Empty means DefaultProtectedNames.
	ProtectedNames []string
	// Getenv looks up sandbox passwords; defaults to os.Getenv.
	Getenv func(string) string
}

const (
	defaultPageSize = 25
	maxPageSize     = 100
)

type server struct {
	api    API
	cfg    Config
	getenv func(string) string
}

// Register adds the read-only tools to s, and the tools that change state
// according to the switches in cfg.
func Register(s *mcp.Server, api API, cfg Config) {
	if len(cfg.ProtectedNames) == 0 {
		cfg.ProtectedNames = DefaultProtectedNames
	}
	s.AddReceivingMiddleware(hideArgumentValues)
	t := &server{api: api, cfg: cfg, getenv: cfg.Getenv}
	if t.getenv == nil {
		t.getenv = os.Getenv
	}
	add(s, "list_sockets", "List sockets",
		"List Border0 sockets (protected resources such as SSH hosts, databases, HTTP apps). "+
			"Use to find a socket's id/name or to see which sockets exist, their type, tags, connectors and whether recording is on. "+
			"Filter by name, free-text search, type or tag. Secrets are never returned.",
		t.listSockets)
	add(s, "get_socket", "Get socket details",
		"Get full details of one socket by id or name: settings, upstream configuration and connector assignments. "+
			"Use after list_sockets when you need the upstream host/port or how a socket is wired. Credentials are redacted.",
		t.getSocket)
	add(s, "list_connectors", "List connectors",
		"List Border0 connectors (agents that expose sockets) with connection status, last-seen time, version and host info. "+
			"Use to check whether a connector is online.",
		t.listConnectors)
	add(s, "list_sessions", "List sessions",
		"List access sessions (who connected to which socket, when, and the result), newest first. "+
			"TLS sessions are hidden unless include_tls is true because there are very many of them. "+
			"Use filters to narrow by socket, user, result or time window; page with page/page_size. "+
			"Sessions with recordings list their recording ids; fetch content with get_session_recording.",
		t.listSessions)
	add(s, "get_session", "Get session details",
		"Get full details of one session (needs socket_id and session_id from list_sessions): "+
			"client/device info, risk score, summary and recording ids. Recording content is not included; use get_session_recording.",
		t.getSession)
	add(s, "get_session_recording", "Get session recording",
		"Read the recorded content of a session in chunks: terminal output for SSH, query log for databases, request events for HTTP. "+
			"Returns kind, total size, the requested slice and next_offset (null when finished); call again with offset=next_offset to continue. "+
			"Pass recording_id when a session has several recordings.",
		t.getSessionRecording)
	add(s, "session_stats", "Session statistics",
		"Aggregated session counts grouped by location (client IP), socket or user, with optional filters. "+
			"Use for questions like who accessed what most, or where connections come from.",
		t.sessionStats)
	add(s, "list_audit_actions", "List audit actions",
		"List the organization's audit log of administrative actions (who changed which resource and when). "+
			"Filter by actor email, resource type or resource id.",
		t.listAuditActions)
	if cfg.EnableWrites {
		t.registerWriteTools(s)
	}
	t.registerSocketTools(s)
	t.registerConnectorTools(s)
	t.registerIAMTools(s)
}

// argumentTypeRE matches the part of the MCP SDK's argument validation error
// that prints the rejected value.
var argumentTypeRE = regexp.MustCompile(`(?s)type: .* has type`)

// hideArgumentValues removes argument values from the errors the MCP SDK
// returns before a handler runs. Without it, an upstream_configuration sent as
// a JSON string instead of an object is echoed back with its passwords.
func hideArgumentValues(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		res, err := next(ctx, method, req)
		if r, ok := res.(*mcp.CallToolResult); ok && r != nil && r.IsError {
			for _, c := range r.Content {
				if tc, ok := c.(*mcp.TextContent); ok && strings.HasPrefix(tc.Text, `validating "arguments"`) {
					tc.Text = argumentTypeRE.ReplaceAllString(tc.Text, "type: the value has type")
				}
			}
		}
		return res, err
	}
}

// add registers a read-only tool whose handler returns a value that is
// redacted and serialized as a single compact-JSON text item.
func add[In any](s *mcp.Server, name, title, desc string, h func(context.Context, In) (any, error)) {
	addWithAnnotations(s, name, title, desc, &mcp.ToolAnnotations{ReadOnlyHint: true, Title: title}, h)
}

func addWithAnnotations[In any](s *mcp.Server, name, title, desc string, ann *mcp.ToolAnnotations, h func(context.Context, In) (any, error)) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        name,
		Title:       title,
		Description: desc,
		Annotations: ann,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		out, err := h(ctx, in)
		if err != nil {
			// Errors can quote the API: apply the content-based redaction rules too.
			if text, ok := redact.Value(err.Error()).(string); ok && text != err.Error() {
				err = errors.New(text)
			}
			return nil, nil, err
		}
		text, err := compactJSON(redact.Value(out))
		if err != nil {
			return nil, nil, fmt.Errorf("encoding result: %w", err)
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
	})
}

func compactJSON(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return string(bytes.TrimRight(buf.Bytes(), "\n")), nil
}

// clampPageSize applies the default (25) and maximum (100) page size.
func clampPageSize(n int) int {
	if n <= 0 {
		return defaultPageSize
	}
	return min(n, maxPageSize)
}

// pageQuery sets page and page_size on q.
func pageQuery(q url.Values, page, pageSize int) {
	if page > 0 {
		q.Set("page", strconv.Itoa(page))
	}
	q.Set("page_size", strconv.Itoa(clampPageSize(pageSize)))
}

func setIf(q url.Values, key, val string) {
	if val != "" {
		q.Set(key, val)
	}
}

func addAll(q url.Values, key string, vals []string) {
	for _, v := range vals {
		if v != "" {
			q.Add(key, v)
		}
	}
}

func validateAuthResult(v string) error {
	if v != "" && v != "success" && v != "denied" {
		return fmt.Errorf("auth_result must be \"success\" or \"denied\", got %q", v)
	}
	return nil
}

// --- generic JSON helpers ---

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

// pick copies the listed keys that are present in m into a new map.
func pick(m map[string]any, keys ...string) map[string]any {
	out := make(map[string]any, len(keys))
	for _, k := range keys {
		if v, ok := m[k]; ok {
			out[k] = v
		}
	}
	return out
}

// dig follows nested object keys and returns nil when any step is missing.
func dig(m map[string]any, path ...string) any {
	var cur any = m
	for _, p := range path {
		cm := asMap(cur)
		if cm == nil {
			return nil
		}
		cur = cm[p]
	}
	return cur
}
