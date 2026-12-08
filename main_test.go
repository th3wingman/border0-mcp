package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/th3wingman/border0-mcp/internal/b0api"
	"github.com/th3wingman/border0-mcp/internal/tools"
)

// fakeAPI serves canned JSON by path and records every request.
type fakeAPI struct {
	mu       sync.Mutex
	routes   map[string]fakeResponse
	requests []string // "METHOD /path?query" with the query sorted
	auth     []string
	bodies   []string // request bodies, parallel to requests
}

type fakeResponse struct {
	status int
	body   string
}

func newFakeAPI(t *testing.T, routes map[string]fakeResponse) (*fakeAPI, *httptest.Server) {
	f := &fakeAPI{routes: routes}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqBody, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.bodies = append(f.bodies, string(reqBody))
		f.requests = append(f.requests, r.Method+" "+r.URL.Path+"?"+r.URL.Query().Encode())
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		f.mu.Unlock()
		// Routes are keyed by path, or by path?format=text for the text variant.
		resp, ok := f.routes[r.Method+" "+r.URL.Path]
		if !ok {
			resp, ok = f.routes[r.URL.Path+"?"+r.URL.Query().Get("format")]
		}
		if !ok {
			resp, ok = f.routes[r.URL.Path]
		}
		if !ok {
			resp = fakeResponse{404, `{"error_message":"no such route"}`}
		}
		if resp.status == 0 {
			resp.status = 200
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.status)
		fmt.Fprint(w, resp.body)
	}))
	t.Cleanup(ts.Close)
	return f, ts
}

func (f *fakeAPI) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[len(f.requests)-1]
}

// rpc posts one JSON-RPC request to the MCP handler and returns the result.
func rpc(t *testing.T, h http.Handler, method string, params any) map[string]any {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Host = "border0-mcp.your-tailnet.ts.net:8108"
	req.Header.Set("Origin", "http://example.invalid")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("%s: HTTP %d: %s", method, rec.Code, rec.Body.String())
	}
	var resp struct {
		Result map[string]any `json:"result"`
		Error  any            `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("%s: bad response %q: %v", method, rec.Body.String(), err)
	}
	if resp.Error != nil {
		t.Fatalf("%s: rpc error: %v", method, resp.Error)
	}
	return resp.Result
}

// callTool returns the tool's text content and isError flag.
func callTool(t *testing.T, h http.Handler, name string, args any) (string, bool) {
	t.Helper()
	res := rpc(t, h, "tools/call", map[string]any{"name": name, "arguments": args})
	content, _ := res["content"].([]any)
	if len(content) != 1 {
		t.Fatalf("%s: want exactly 1 content item, got %v", name, res)
	}
	item := content[0].(map[string]any)
	if item["type"] != "text" {
		t.Fatalf("%s: content type %v", name, item["type"])
	}
	if _, has := res["structuredContent"]; has {
		t.Errorf("%s: unexpected structuredContent", name)
	}
	isErr, _ := res["isError"].(bool)
	return item["text"].(string), isErr
}

func callJSON(t *testing.T, h http.Handler, name string, args any) map[string]any {
	t.Helper()
	text, isErr := callTool(t, h, name, args)
	if isErr {
		t.Fatalf("%s: unexpected tool error: %s", name, text)
	}
	if strings.Contains(text, "\n") {
		t.Errorf("%s: result is not compact JSON", name)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatalf("%s: result not JSON: %v: %s", name, err, text)
	}
	return m
}

func setup(t *testing.T, routes map[string]fakeResponse) (http.Handler, *fakeAPI) {
	return setupWith(t, routes, tools.Config{})
}

func setupWith(t *testing.T, routes map[string]fakeResponse, cfg tools.Config) (http.Handler, *fakeAPI) {
	f, ts := newFakeAPI(t, routes)
	return newHandler(b0api.New(ts.URL, "test-token"), cfg), f
}

func TestToolsListIsEightReadOnlyTools(t *testing.T) {
	h, _ := setup(t, nil)
	res := rpc(t, h, "tools/list", map[string]any{})
	tools := res["tools"].([]any)
	want := []string{"list_sockets", "get_socket", "list_connectors", "list_sessions",
		"get_session", "get_session_recording", "session_stats", "list_audit_actions"}
	if len(tools) != len(want) {
		t.Fatalf("got %d tools, want %d", len(tools), len(want))
	}
	names := map[string]bool{}
	for _, tl := range tools {
		m := tl.(map[string]any)
		names[m["name"].(string)] = true
		ann, _ := m["annotations"].(map[string]any)
		if ann["readOnlyHint"] != true {
			t.Errorf("%v: readOnlyHint not true", m["name"])
		}
		if m["title"] == "" || m["description"] == "" {
			t.Errorf("%v: missing title/description", m["name"])
		}
	}
	for _, n := range want {
		if !names[n] {
			t.Errorf("missing tool %s", n)
		}
	}
}

func TestHealthzAndNoHostOrOriginCheck(t *testing.T) {
	h, _ := setup(t, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 200 {
		t.Fatalf("healthz = %d", rec.Code)
	}
	// rpc() sends a foreign Host and Origin and requires HTTP 200.
	rpc(t, h, "tools/list", map[string]any{})
}

func TestListSocketsQueryAndTrim(t *testing.T) {
	h, f := setup(t, map[string]fakeResponse{"/sockets": {body: `{
		"pagination":{"current_page":2,"total_records":30},
		"list":[{"socket_id":"s1","name":"n","display_name":"N","socket_type":"ssh","upstream_type":"ssh",
		 "upstream_password":"pw","upstream_key":"k","protected_password":"pp","sshkey":"sk","upstream_username":"root",
		 "private_socket":false,"alive":true,"tags":{"env":"prod"},"recording_enabled":true,
		 "private_network_ipv4":"100.64.0.1","unrelated_field":"dropped",
		 "connectors":[{"connector_id":"c1","name":"cn"}]}]}`}})
	out := callJSON(t, h, "list_sockets", map[string]any{"name": "n", "search": "s", "socket_type": "ssh", "tag": "env=prod", "page": 2})
	if got, want := f.last(), "GET /sockets?name=n&page=2&page_size=25&search=s&socket_type=ssh&tag=env%3Dprod"; got != want {
		t.Errorf("request = %q, want %q", got, want)
	}
	raw, _ := json.Marshal(out)
	for _, secret := range []string{"pw", "\"k\"", "pp", "sk"} {
		if strings.Contains(string(raw), "\""+strings.Trim(secret, "\"")+"\"") {
			t.Errorf("secret %s leaked: %s", secret, raw)
		}
	}
	s := out["sockets"].([]any)[0].(map[string]any)
	if s["name"] != "n" || s["private_network_ipv4"] != "100.64.0.1" || s["unrelated_field"] != nil {
		t.Errorf("unexpected trim: %v", s)
	}
	if s["connectors"].([]any)[0].(map[string]any)["name"] != "cn" {
		t.Errorf("connectors: %v", s["connectors"])
	}
	if out["pagination"].(map[string]any)["current_page"] != float64(2) {
		t.Errorf("pagination: %v", out["pagination"])
	}
}

func TestPageSizeClamped(t *testing.T) {
	h, f := setup(t, map[string]fakeResponse{"/sockets": {body: `{"list":[]}`}, "/audit_actions": {body: `{"list":[]}`}})
	callJSON(t, h, "list_sockets", map[string]any{"page_size": 5000})
	if got := f.last(); !strings.Contains(got, "page_size=100") {
		t.Errorf("request = %q", got)
	}
	callJSON(t, h, "list_audit_actions", map[string]any{"actor_email": "a@b.c", "resource_type": "socket", "resource_id": "r", "page_size": 7})
	if got, want := f.last(), "GET /audit_actions?actor_email=a%40b.c&page_size=7&resource_id=r&resource_type=socket"; got != want {
		t.Errorf("request = %q, want %q", got, want)
	}
}

func TestGetSocketMergesAndRedacts(t *testing.T) {
	h, f := setup(t, map[string]fakeResponse{
		"/socket/my-sock": {body: `{"socket_id":"id-1","name":"my-sock","upstream_password":"pw","upstream_username":"u"}`},
		"/socket/id-1/upstream_configurations": {body: `{"list":[{"config":{"hostname":"db",
			"username_and_password_auth_configuration":{"username":"u","password":"pw2"},
			"tls":{"private_key":"-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"}}}]}`},
		"/socket/id-1/connectors": {body: `{"list":[{"connector_id":"c1","socket_upstream_config":{"x":{"password":"pw3"}}}]}`},
	})
	text, isErr := callTool(t, h, "get_socket", map[string]any{"socket_id_or_name": "my-sock"})
	if isErr {
		t.Fatal(text)
	}
	for _, leak := range []string{"pw", "pw2", "pw3", "BEGIN RSA", "abc"} {
		if strings.Contains(text, `"`+leak+`"`) || strings.Contains(text, "BEGIN RSA") {
			t.Fatalf("leaked %q in %s", leak, text)
		}
	}
	var m map[string]any
	_ = json.Unmarshal([]byte(text), &m)
	if m["upstream_username"] != "u" || m["upstream_configurations"] == nil || m["connector_details"] == nil {
		t.Errorf("merged object incomplete: %s", text)
	}
	if _, has := m["secondary_errors"]; has {
		t.Errorf("unexpected secondary_errors")
	}
	if len(f.requests) != 3 {
		t.Errorf("requests = %v", f.requests)
	}
}

func TestGetSocketSecondaryFailureIsReported(t *testing.T) {
	h, _ := setup(t, map[string]fakeResponse{
		"/socket/id-1":                         {body: `{"socket_id":"id-1","name":"s"}`},
		"/socket/id-1/upstream_configurations": {status: 500, body: `{"error_message":"boom"}`},
		"/socket/id-1/connectors":              {body: `{"list":[]}`},
	})
	out := callJSON(t, h, "get_socket", map[string]any{"socket_id_or_name": "id-1"})
	errs := out["secondary_errors"].(map[string]any)
	if !strings.Contains(errs["upstream_configurations"].(string), "HTTP 500: boom") {
		t.Errorf("secondary_errors = %v", errs)
	}
	if out["connector_details"] == nil || out["name"] != "s" {
		t.Errorf("tool should still succeed: %v", out)
	}
}

func TestListConnectorsTrim(t *testing.T) {
	h, _ := setup(t, map[string]fakeResponse{"/connectors": {body: `{"list":[{"connector_id":"c1","name":"cn","is_connected":true,
		"active_tokens":2,"metadata":{"connector_internal_metadata":{"version":"1.2","ip_address":"1.2.3.4",
		"host_metadata":{"hostname":"h","os":"linux","kernel_version":"x"},"ip_metadata":{"isp":"x"}}}}]}`}})
	out := callJSON(t, h, "list_connectors", nil)
	c := out["connectors"].([]any)[0].(map[string]any)
	if c["version"] != "1.2" || c["hostname"] != "h" || c["is_connected"] != true || c["active_tokens"] != float64(2) {
		t.Errorf("connector = %v", c)
	}
	if c["metadata"] != nil {
		t.Errorf("metadata not trimmed")
	}
}

const sessionsBody = `{"pagination":{"current_page":1,"next_page":2,"total_records":4},"session_logs":[
 {"session_id":"a","socket_id":"s","socket_name":"x","session_type":"tls","user_email":"u@x"},
 {"session_id":"b","socket_id":"s","socket_name":"x","session_type":"ssh","user_email":"u@x","result":"success",
  "risk_score":3,"llm_title":"t","picture":"dropped","recordings":[{"recording_id":"r1","recording_type":"asciinema","start_time":"t","data":"BIG"}]},
 {"session_id":"c","socket_id":"s","socket_name":"x","session_type":"tls"},
 {"session_id":"d","socket_id":"s","socket_name":"x","session_type":"database"}]}`

func TestListSessionsFiltersTLSAndBuildsQuery(t *testing.T) {
	h, f := setup(t, map[string]fakeResponse{"/sessions": {body: sessionsBody}})
	out := callJSON(t, h, "list_sessions", map[string]any{
		"socket_names": []string{"a", "b"}, "user_emails": []string{"u@x"}, "auth_result": "denied",
		"start_date_after": "2026-01-01T00:00:00Z", "start_date_before": "2026-02-01T00:00:00Z",
		"finished": false, "page": 3, "page_size": 10,
	})
	want := url.Values{
		"socket_names": {"a", "b"}, "user_emails": {"u@x"}, "auth_result": {"denied"},
		"start_date_after": {"2026-01-01T00:00:00Z"}, "start_date_before": {"2026-02-01T00:00:00Z"},
		"finished": {"false"}, "page": {"3"}, "page_size": {"10"},
	}
	if got := f.last(); got != "GET /sessions?"+want.Encode() {
		t.Errorf("request = %q, want %q", got, "GET /sessions?"+want.Encode())
	}
	if n := len(out["sessions"].([]any)); n != 2 {
		t.Errorf("sessions = %d, want 2 (tls hidden)", n)
	}
	if out["hidden_tls_sessions"] != float64(2) {
		t.Errorf("hidden_tls_sessions = %v", out["hidden_tls_sessions"])
	}
	if out["pagination"].(map[string]any)["next_page"] != float64(2) {
		t.Errorf("pagination = %v", out["pagination"])
	}
	s := out["sessions"].([]any)[0].(map[string]any)
	rec := s["recordings"].([]any)[0].(map[string]any)
	if _, has := rec["data"]; has || rec["recording_id"] != "r1" || s["picture"] != nil || s["risk_score"] != float64(3) {
		t.Errorf("session trim wrong: %v", s)
	}

	out = callJSON(t, h, "list_sessions", map[string]any{"include_tls": true})
	if n := len(out["sessions"].([]any)); n != 4 || out["hidden_tls_sessions"] != float64(0) {
		t.Errorf("include_tls: sessions=%d hidden=%v", n, out["hidden_tls_sessions"])
	}
}

func TestListSessionsRejectsBadAuthResult(t *testing.T) {
	h, f := setup(t, nil)
	text, isErr := callTool(t, h, "list_sessions", map[string]any{"auth_result": "maybe"})
	if !isErr || !strings.Contains(text, "auth_result") {
		t.Errorf("got %q isErr=%v", text, isErr)
	}
	if len(f.requests) != 0 {
		t.Errorf("API should not be called")
	}
}

func TestGetSessionReplacesRecordingData(t *testing.T) {
	h, _ := setup(t, map[string]fakeResponse{"/session/s1/x1": {body: `{"session_id":"x1","token":"tok","recordings":[{"recording_id":"r","data":"12345"}]}`}})
	text, _ := callTool(t, h, "get_session", map[string]any{"socket_id": "s1", "session_id": "x1"})
	if strings.Contains(text, "12345") || strings.Contains(text, `"tok"`) {
		t.Errorf("leak: %s", text)
	}
	if !strings.Contains(text, `"data_bytes":5`) || !strings.Contains(text, `"token":"[redacted]"`) {
		t.Errorf("unexpected: %s", text)
	}
}

func TestSessionStats(t *testing.T) {
	h, f := setup(t, map[string]fakeResponse{"/sessions/stats/users": {body: `{"users":[{"user_email":"u","count":3}]}`}})
	out := callJSON(t, h, "session_stats", map[string]any{"stats_type": "users", "auth_result": "success",
		"start_date": "2026-01-01T00:00:00Z", "end_date": "2026-01-02T00:00:00Z", "finished": true, "socket_names": []string{"a"}})
	want := url.Values{"auth_result": {"success"}, "start_date": {"2026-01-01T00:00:00Z"}, "end_date": {"2026-01-02T00:00:00Z"},
		"finished": {"true"}, "socket_names": {"a"}}
	if f.last() != "GET /sessions/stats/users?"+want.Encode() {
		t.Errorf("request = %q", f.last())
	}
	if len(out["users"].([]any)) != 1 {
		t.Errorf("out = %v", out)
	}
	if _, isErr := callTool(t, h, "session_stats", map[string]any{"stats_type": "bogus"}); !isErr {
		t.Errorf("bogus stats_type accepted")
	}
}

func TestAPIErrorsBecomeToolErrors(t *testing.T) {
	h, f := setup(t, map[string]fakeResponse{
		"/socket/missing": {status: 404, body: `{"error_message":"socket not found"}`},
		"/sockets":        {status: 403, body: `{"error_message":"forbidden by role policy","status_code":403}`},
		"/connectors":     {status: 401, body: `not json at all`},
	})
	text, isErr := callTool(t, h, "get_socket", map[string]any{"socket_id_or_name": "missing"})
	if !isErr || !strings.Contains(text, "HTTP 404") || !strings.Contains(text, "socket not found") {
		t.Errorf("404: %q %v", text, isErr)
	}
	text, isErr = callTool(t, h, "list_sockets", map[string]any{})
	if !isErr || !strings.Contains(text, "HTTP 403: forbidden by role policy") {
		t.Errorf("403: %q %v", text, isErr)
	}
	text, isErr = callTool(t, h, "list_connectors", nil)
	if !isErr || !strings.Contains(text, "HTTP 401: not json at all") {
		t.Errorf("401: %q %v", text, isErr)
	}
	for _, a := range f.auth {
		if a != "Bearer test-token" {
			t.Errorf("Authorization = %q", a)
		}
	}
}

func TestAPIErrorsRetried5xx(t *testing.T) {
	h, f := setup(t, map[string]fakeResponse{"/connectors": {status: 503, body: `{"error_message":"down"}`}})
	text, isErr := callTool(t, h, "list_connectors", nil)
	if !isErr || !strings.Contains(text, "HTTP 503: down") {
		t.Errorf("got %q", text)
	}
	if len(f.requests) != 3 {
		t.Errorf("attempts = %d, want 3", len(f.requests))
	}
}

func recordingRoutes(textBody, rawBody string) map[string]fakeResponse {
	p := "/session/s1/x1/session_log"
	return map[string]fakeResponse{
		p + "?text": {body: textBody},
		p:           {body: rawBody},
	}
}

func TestRecordingTextPagingNeverSplitsRunes(t *testing.T) {
	text := strings.Repeat("aé€😀", 50) // 1+2+3+4 bytes per group = 10 bytes
	body, _ := json.Marshal(map[string]string{"session_log": text})
	h, f := setup(t, recordingRoutes(string(body), ""))

	var got strings.Builder
	offset := 0
	for pages := 0; ; pages++ {
		if pages > 200 {
			t.Fatal("paging does not terminate")
		}
		out := callJSON(t, h, "get_session_recording", map[string]any{"socket_id": "s1", "session_id": "x1", "offset": offset, "max_bytes": 17})
		content := out["content"].(string)
		if !strings.Contains(f.last(), "format=text") {
			t.Errorf("request = %q", f.last())
		}
		if out["kind"] != "text" || out["total_bytes"] != float64(len(text)) {
			t.Fatalf("out = %v", out)
		}
		if !strings.HasPrefix(text[int(out["offset"].(float64)):], content) || int(out["returned"].(float64)) != len(content) {
			t.Fatalf("content/offset mismatch: %v", out)
		}
		if len(content) > 17 || len(content) == 0 {
			t.Fatalf("content size %d", len(content))
		}
		got.WriteString(content)
		if out["next_offset"] == nil {
			break
		}
		offset = int(out["next_offset"].(float64))
	}
	if got.String() != text {
		t.Errorf("reassembled text differs (len %d vs %d)", got.Len(), len(text))
	}
}

func TestRecordingOffsetInsideRuneAdvances(t *testing.T) {
	body, _ := json.Marshal(map[string]string{"session_log": "a€b"}) // € occupies bytes 1..3
	h, _ := setup(t, recordingRoutes(string(body), ""))
	out := callJSON(t, h, "get_session_recording", map[string]any{"socket_id": "s1", "session_id": "x1", "offset": 2})
	if out["offset"] != float64(4) || out["content"] != "b" || out["next_offset"] != nil {
		t.Errorf("out = %v", out)
	}
	text, isErr := callTool(t, h, "get_session_recording", map[string]any{"socket_id": "s1", "session_id": "x1", "offset": 99})
	if !isErr || !strings.Contains(text, "beyond") {
		t.Errorf("offset past end: %q %v", text, isErr)
	}
}

func TestRecordingMaxBytesIsCapped(t *testing.T) {
	text := strings.Repeat("x", 100000)
	body, _ := json.Marshal(map[string]string{"session_log": text})
	h, _ := setup(t, recordingRoutes(string(body), ""))
	out := callJSON(t, h, "get_session_recording", map[string]any{"socket_id": "s1", "session_id": "x1", "max_bytes": 1000000})
	if out["returned"] != float64(64000) || out["next_offset"] != float64(64000) {
		t.Errorf("out returned=%v next=%v", out["returned"], out["next_offset"])
	}
	out = callJSON(t, h, "get_session_recording", map[string]any{"socket_id": "s1", "session_id": "x1"})
	if out["returned"] != float64(16000) {
		t.Errorf("default returned = %v", out["returned"])
	}
}

func TestRecordingEventsPageByIndex(t *testing.T) {
	var evs []string
	for i := 0; i < 10; i++ {
		evs = append(evs, fmt.Sprintf(`{"i":%d,"pad":"%s"}`, i, strings.Repeat("p", 20)))
	}
	body := `{"events":[` + strings.Join(evs, ",") + `]}`
	h, _ := setup(t, recordingRoutes(body, ""))
	seen := 0
	offset := 0
	for {
		out := callJSON(t, h, "get_session_recording", map[string]any{"socket_id": "s1", "session_id": "x1", "offset": offset, "max_bytes": 100})
		page := out["content"].([]any)
		if out["kind"] != "events" || out["total_events"] != float64(10) || len(page) == 0 {
			t.Fatalf("out = %v", out)
		}
		for _, e := range page {
			if int(e.(map[string]any)["i"].(float64)) != seen {
				t.Fatalf("event order broken at %d", seen)
			}
			seen++
		}
		if out["next_offset"] == nil {
			break
		}
		offset = int(out["next_offset"].(float64))
	}
	if seen != 10 {
		t.Errorf("saw %d events", seen)
	}
}

func TestRecordingFallsBackToRawWhenTextUnavailable(t *testing.T) {
	routes := recordingRoutes("", `"{\"cmd\":\"SELECT 1\"}\n{\"cmd\":\"SELECT 2\"}"`)
	routes["/session/s1/x1/session_log?text"] = fakeResponse{404, `{"error_message":"Could not download recording"}`}
	h, f := setup(t, routes)
	out := callJSON(t, h, "get_session_recording", map[string]any{"socket_id": "s1", "session_id": "x1", "recording_id": "r9"})
	if out["kind"] != "raw" || out["format"] != "raw" || !strings.Contains(out["content"].(string), "SELECT 2") {
		t.Errorf("out = %v", out)
	}
	if len(f.requests) != 2 || !strings.Contains(f.requests[0], "format=text") || strings.Contains(f.requests[1], "format=") ||
		!strings.Contains(f.requests[1], "recording_id=r9") {
		t.Errorf("requests = %v", f.requests)
	}
}

func TestRecordingRealErrorsAndEmpty(t *testing.T) {
	p := "/session/s1/x1/session_log"
	h, _ := setup(t, map[string]fakeResponse{p + "?text": {status: 404, body: `{"error_message":"Could not download recording"}`}, p: {status: 404, body: `{"error_message":"Could not download recording"}`}})
	text, isErr := callTool(t, h, "get_session_recording", map[string]any{"socket_id": "s1", "session_id": "x1"})
	if !isErr || !strings.Contains(text, "HTTP 404: Could not download recording") {
		t.Errorf("got %q %v", text, isErr)
	}
	h, _ = setup(t, recordingRoutes(`{}`, ``))
	out := callJSON(t, h, "get_session_recording", map[string]any{"socket_id": "s1", "session_id": "x1"})
	if out["kind"] != "empty" || out["total_bytes"] != float64(0) || out["next_offset"] != nil {
		t.Errorf("out = %v", out)
	}
}

func TestRecordingContentWithPrivateKeyIsRedacted(t *testing.T) {
	body, _ := json.Marshal(map[string]string{"session_log": "cat key\n-----BEGIN OPENSSH PRIVATE KEY-----\nzzz\n-----END OPENSSH PRIVATE KEY-----"})
	h, _ := setup(t, recordingRoutes(string(body), ""))
	text, _ := callTool(t, h, "get_session_recording", map[string]any{"socket_id": "s1", "session_id": "x1"})
	if strings.Contains(text, "zzz") || !strings.Contains(text, "[redacted]") {
		t.Errorf("got %s", text)
	}
}

func TestEmptyErrorBodyStillExplained(t *testing.T) {
	h, _ := setup(t, map[string]fakeResponse{"/socket/gone": {status: 404, body: `{}`}})
	text, isErr := callTool(t, h, "get_socket", map[string]any{"socket_id_or_name": "gone"})
	if !isErr || text != "Border0 API error: HTTP 404: no error message in response body" {
		t.Errorf("got %q", text)
	}
}

// rpcRaw posts a JSON-RPC request and returns the raw response body.
func rpcRaw(t *testing.T, h http.Handler, method string, params any) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Body.String()
}
