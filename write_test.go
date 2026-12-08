package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/th3wingman/border0-mcp/internal/tools"
)

const (
	connID    = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	sessionID = "11111111-2222-4333-8444-555555555555"
	socketID  = "99999999-8888-4777-8666-555555555555"
)

func fakeEnv(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func writeSetup(t *testing.T, routes map[string]fakeResponse, env map[string]string) (http.Handler, *fakeAPI) {
	return setupWith(t, routes, tools.Config{EnableWrites: true, Getenv: fakeEnv(env)})
}

func TestWriteToolGating(t *testing.T) {
	h, _ := setup(t, nil)
	if n := len(rpc(t, h, "tools/list", map[string]any{})["tools"].([]any)); n != 8 {
		t.Errorf("without writes: %d tools, want 8", n)
	}
	h, _ = writeSetup(t, nil, nil)
	got := map[string]map[string]any{}
	for _, tl := range rpc(t, h, "tools/list", map[string]any{})["tools"].([]any) {
		m := tl.(map[string]any)
		got[m["name"].(string)], _ = m["annotations"].(map[string]any)
	}
	if len(got) != 13 {
		t.Fatalf("with writes: %d tools, want 13", len(got))
	}
	wantReadOnly := map[string]bool{"get_connector_invite_status": true}
	destructive := map[string]bool{"delete_sandbox_socket": true, "kill_session": true}
	for _, n := range []string{"create_connector_invite", "get_connector_invite_status", "create_sandbox_socket", "delete_sandbox_socket", "kill_session"} {
		ann, ok := got[n]
		if !ok {
			t.Fatalf("missing %s", n)
		}
		if (ann["readOnlyHint"] == true) != wantReadOnly[n] {
			t.Errorf("%s readOnlyHint = %v", n, ann["readOnlyHint"])
		}
		if !wantReadOnly[n] {
			if d, _ := ann["destructiveHint"].(bool); d != destructive[n] {
				t.Errorf("%s destructiveHint = %v", n, ann["destructiveHint"])
			}
		}
	}
	// Unknown tool without the gate must fail.
	h, _ = setup(t, nil)
	rec := rpcRaw(t, h, "tools/call", map[string]any{"name": "kill_session", "arguments": map[string]any{}})
	if !strings.Contains(rec, "error") {
		t.Errorf("kill_session callable without gate: %s", rec)
	}
}

func TestCreateConnectorInvite(t *testing.T) {
	h, f := writeSetup(t, map[string]fakeResponse{"POST /connector/install_tokens": {body: `{"token":"abc123XYZ_-","expires_at":"2026-01-01T08:00:00Z"}`}}, nil)
	out := callJSON(t, h, "create_connector_invite", map[string]any{})
	if out["invite_code"] != "abc123XYZ_-" || out["single_use"] != true || out["expires_at"] == nil || len(out) != 3 {
		t.Errorf("out = %v", out)
	}
	if f.last() != "POST /connector/install_tokens?" {
		t.Errorf("request = %q", f.last())
	}
}

func TestPostIsNotRetried(t *testing.T) {
	h, f := writeSetup(t, map[string]fakeResponse{"POST /connector/install_tokens": {status: 503, body: `{"error_message":"down"}`}}, nil)
	text, isErr := callTool(t, h, "create_connector_invite", map[string]any{})
	if !isErr || !strings.Contains(text, "HTTP 503: down") || len(f.requests) != 1 {
		t.Errorf("text=%q isErr=%v requests=%d", text, isErr, len(f.requests))
	}
}

func TestConnectorInviteStatus(t *testing.T) {
	h, f := writeSetup(t, map[string]fakeResponse{
		"/connector/install_tokens/pend": {body: `{"install_token":{"token":"pend","expires_at":"E"}}`},
		"/connector/install_tokens/done": {body: `{"install_token":{"token":"done","connector_id":5},"connector":{"connector_id":"` + connID + `","name":"c1","is_connected":true}}`},
	}, nil)
	out := callJSON(t, h, "get_connector_invite_status", map[string]any{"invite_code": "pend"})
	if out["status"] != "pending" || out["connector_id"] != nil {
		t.Errorf("pending: %v", out)
	}
	out = callJSON(t, h, "get_connector_invite_status", map[string]any{"invite_code": "done"})
	if out["status"] != "installed" || out["connector_id"] != connID || out["connector_name"] != "c1" {
		t.Errorf("installed: %v", out)
	}
	if strings.Contains(f.last(), "POST") {
		t.Errorf("status must be a GET")
	}
	if _, isErr := callTool(t, h, "get_connector_invite_status", map[string]any{"invite_code": "../x"}); !isErr {
		t.Errorf("malformed code accepted")
	}
}

var sandboxEnv = map[string]string{
	"BORDER0_MCP_SANDBOX_PASSWORD_SSH":      "fake-ssh-pw",
	"BORDER0_MCP_SANDBOX_PASSWORD_MYSQL":    "fake-mysql-pw",
	"BORDER0_MCP_SANDBOX_PASSWORD_POSTGRES": "fake-pg-pw",
	"BORDER0_MCP_SANDBOX_PASSWORD_VNC":      "fake-vnc-pw",
	"BORDER0_MCP_SANDBOX_PASSWORD_RDP":      "fake-rdp-pw",
}

func TestCreateSandboxSocketBodies(t *testing.T) {
	cases := []struct {
		target, socketType, upstreamType, name string
		recording                              bool
		check                                  func(t *testing.T, cfg map[string]any)
	}{
		{"ssh", "ssh", "ssh", "sandbox-ssh-aaaaaaaa", true, func(t *testing.T, c map[string]any) {
			s := dig(c, "ssh_service_configuration", "standard_ssh_service_configuration").(map[string]any)
			a := s["username_and_password_auth_configuration"].(map[string]any)
			expect(t, c["service_type"], "ssh", s["hostname"], "ssh.playground.border0.io", s["port"], 22.0,
				s["ssh_authentication_type"], "username_and_password", a["username"], "border0", a["password"], "fake-ssh-pw", a["username_provider"], "defined")
		}},
		{"http", "http", "http", "sandbox-http-aaaaaaaa", true, func(t *testing.T, c map[string]any) {
			s := dig(c, "http_service_configuration", "standard_http_service_configuration").(map[string]any)
			expect(t, c["service_type"], "http", s["hostname"], "http.playground.border0.io", s["port"], 80.0, s["scheme"], "http", s["host_header"], "http.playground.border0.io")
		}},
		{"mysql", "database", "mysql", "sandbox-mysql-aaaaaaaa", true, func(t *testing.T, c map[string]any) {
			s := dig(c, "database_service_configuration", "standard_database_service_configuration").(map[string]any)
			a := s["username_and_password_auth_configuration"].(map[string]any)
			expect(t, c["service_type"], "database", s["hostname"], "mysql.playground.border0.io", s["port"], 3306.0, s["protocol"], "mysql",
				s["authentication_type"], "username_and_password", a["username"], "border0", a["password"], "fake-mysql-pw")
		}},
		{"postgres", "database", "postgres", "sandbox-postgres-aaaaaaaa", true, func(t *testing.T, c map[string]any) {
			s := dig(c, "database_service_configuration", "standard_database_service_configuration").(map[string]any)
			a := s["username_and_password_auth_configuration"].(map[string]any)
			expect(t, s["hostname"], "psql.playground.border0.io", s["port"], 5432.0, s["protocol"], "postgres", a["password"], "fake-pg-pw")
		}},
		{"vnc", "vnc", "vnc", "sandbox-vnc-aaaaaaaa", true, func(t *testing.T, c map[string]any) {
			s := c["vnc_service_configuration"].(map[string]any)
			expect(t, c["service_type"], "vnc", s["hostname"], "vnc.playground.border0.io", s["port"], 5900.0, s["password"], "fake-vnc-pw")
		}},
		{"rdp", "rdp", "rdp", "sandbox-rdp-aaaaaaaa", true, func(t *testing.T, c map[string]any) {
			s := c["rdp_service_configuration"].(map[string]any)
			expect(t, c["service_type"], "rdp", s["hostname"], "rdp.playground.border0.io", s["port"], 3389.0, s["username"], "border0", s["password"], "fake-rdp-pw")
		}},
		{"tcp", "tls", "tls", "sandbox-tcp-aaaaaaaa", false, func(t *testing.T, c map[string]any) {
			s := dig(c, "tls_service_configuration", "standard_tls_service_configuration").(map[string]any)
			expect(t, c["service_type"], "tls", dig(c, "tls_service_configuration", "tls_service_type"), "standard",
				s["hostname"], "tcp.playground.border0.io", s["port"], 9000.0)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.target, func(t *testing.T) {
			h, f := writeSetup(t, map[string]fakeResponse{"POST /socket": {body: `{"socket_id":"` + socketID + `","name":"` + tc.name + `","socket_type":"` + tc.socketType +
				`","dnsname":"d.example","upstream_password":"leak","tags":{"managed_by":"border0-mcp","sandbox":"true"},"connectors":[{"connector_id":"` + connID + `","name":"c"}]}`}}, sandboxEnv)
			text, isErr := callTool(t, h, "create_sandbox_socket", map[string]any{"target": tc.target, "connector_id": connID})
			if isErr {
				t.Fatal(text)
			}
			if strings.Contains(text, "leak") || !strings.Contains(text, "svc:"+tc.name) {
				t.Errorf("result = %s", text)
			}
			if f.last() != "POST /socket?" {
				t.Fatalf("request = %q", f.last())
			}
			var body map[string]any
			if err := json.Unmarshal([]byte(f.bodies[len(f.bodies)-1]), &body); err != nil {
				t.Fatal(err)
			}
			expect(t, body["name"], tc.name, body["socket_type"], tc.socketType, body["upstream_type"], tc.upstreamType, body["recording_enabled"], tc.recording)
			if ids := body["connector_ids"].([]any); len(ids) != 1 || ids[0] != connID {
				t.Errorf("connector_ids = %v", ids)
			}
			tags := body["tags"].(map[string]any)
			expect(t, tags["managed_by"], "border0-mcp", tags["sandbox"], "true", len(tags), 2)
			tc.check(t, body["upstream_configuration"].(map[string]any))
		})
	}
}

// expect compares got/want pairs given as alternating arguments.
func expect(t *testing.T, pairs ...any) {
	t.Helper()
	for i := 0; i+1 < len(pairs); i += 2 {
		got, want := pairs[i], pairs[i+1]
		if n, ok := got.(int); ok {
			got = float64(n)
		}
		if n, ok := want.(int); ok {
			want = float64(n)
		}
		if got != want {
			t.Errorf("pair %d: got %v, want %v", i/2, got, want)
		}
	}
}

func dig(m map[string]any, path ...string) any {
	var cur any = m
	for _, p := range path {
		cm, _ := cur.(map[string]any)
		if cm == nil {
			return nil
		}
		cur = cm[p]
	}
	return cur
}

func TestCreateSandboxSocketMissingPasswordAndValidation(t *testing.T) {
	h, f := writeSetup(t, nil, map[string]string{"BORDER0_MCP_SANDBOX_PASSWORD_SSH": "x"})
	text, isErr := callTool(t, h, "create_sandbox_socket", map[string]any{"target": "mysql", "connector_id": connID})
	if !isErr || !strings.Contains(text, "BORDER0_MCP_SANDBOX_PASSWORD_MYSQL") {
		t.Errorf("missing password: %q %v", text, isErr)
	}
	for name, args := range map[string]map[string]any{
		"bad target":      {"target": "ftp", "connector_id": connID},
		"bad connector":   {"target": "ssh", "connector_id": "nope"},
		"uppercase name":  {"target": "ssh", "connector_id": connID, "name": "Bad"},
		"underscore name": {"target": "ssh", "connector_id": connID, "name": "a_b"},
		"dash edge":       {"target": "ssh", "connector_id": connID, "name": "-a"},
		"long name":       {"target": "ssh", "connector_id": connID, "name": strings.Repeat("a", 64)},
		"tcp recording":   {"target": "tcp", "connector_id": connID, "recording_enabled": true},
	} {
		if _, isErr := callTool(t, h, "create_sandbox_socket", args); !isErr {
			t.Errorf("%s accepted", name)
		}
	}
	if len(f.requests) != 0 {
		t.Errorf("API called: %v", f.requests)
	}
}

func TestCreateSandboxSocketCustomNameAndRecordingOff(t *testing.T) {
	h, f := writeSetup(t, map[string]fakeResponse{"POST /socket": {body: `{"socket_id":"` + socketID + `"}`}}, sandboxEnv)
	callJSON(t, h, "create_sandbox_socket", map[string]any{"target": "ssh", "connector_id": connID, "name": "my-box", "recording_enabled": false})
	var body map[string]any
	_ = json.Unmarshal([]byte(f.bodies[0]), &body)
	if body["name"] != "my-box" || body["recording_enabled"] != false {
		t.Errorf("body = %v", body)
	}
}

func TestDeleteSandboxSocket(t *testing.T) {
	h, f := writeSetup(t, map[string]fakeResponse{
		"GET /socket/border0-mcp":    {body: `{"socket_id":"` + socketID + `","name":"border0-mcp","tags":{}}`},
		"GET /socket/half":           {body: `{"socket_id":"` + socketID + `","name":"half","tags":{"managed_by":"border0-mcp"}}`},
		"GET /socket/wrongval":       {body: `{"socket_id":"` + socketID + `","name":"w","tags":{"managed_by":"border0-mcp","sandbox":"false"}}`},
		"GET /socket/sb":             {body: `{"socket_id":"` + socketID + `","name":"sb","tags":{"managed_by":"border0-mcp","sandbox":"true"}}`},
		"DELETE /socket/" + socketID: {status: 204},
	}, nil)
	for _, n := range []string{"border0-mcp", "half", "wrongval"} {
		text, isErr := callTool(t, h, "delete_sandbox_socket", map[string]any{"socket_id_or_name": n})
		if !isErr || !strings.Contains(text, "refusing") {
			t.Errorf("%s: %q %v", n, text, isErr)
		}
	}
	for _, r := range f.requests {
		if strings.HasPrefix(r, "DELETE") {
			t.Fatalf("DELETE sent for untagged socket: %v", f.requests)
		}
	}
	out := callJSON(t, h, "delete_sandbox_socket", map[string]any{"socket_id_or_name": "sb"})
	if out["deleted"] != true || out["socket_id"] != socketID {
		t.Errorf("out = %v", out)
	}
	if f.last() != "DELETE /socket/"+socketID+"?" {
		t.Errorf("last = %q", f.last())
	}
}

func TestKillSession(t *testing.T) {
	h, f := writeSetup(t, map[string]fakeResponse{"PUT /session/" + socketID + "/" + sessionID: {body: `{"session_id":"` + sessionID + `","socket_id":"` + socketID + `","killed":true,"picture":"x"}`}}, nil)
	out := callJSON(t, h, "kill_session", map[string]any{"socket_id": socketID, "session_id": sessionID})
	if out["killed"] != true || out["picture"] != nil {
		t.Errorf("out = %v", out)
	}
	if f.last() != "PUT /session/"+socketID+"/"+sessionID+"?" || f.bodies[0] != `{"killed":true}` {
		t.Errorf("request %q body %q", f.last(), f.bodies[0])
	}
	if _, isErr := callTool(t, h, "kill_session", map[string]any{"socket_id": "../x", "session_id": sessionID}); !isErr {
		t.Errorf("bad uuid accepted")
	}
	if len(f.requests) != 1 {
		t.Errorf("requests = %v", f.requests)
	}
}
