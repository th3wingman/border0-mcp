package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/th3wingman/border0-mcp/internal/tools"
)

const (
	tokID   = "77777777-6666-4555-8444-333333333333"
	saID    = "12121212-3434-4565-8787-909090909090"
	saPath  = "/organizations/iam/service_accounts"
	secret1 = "b0tok-SECRET-VALUE-1"
)

var (
	allSwitches = tools.Config{EnableWrites: true, EnableDeletes: true, EnableIAM: true}
	connPath    = "/connector/" + connID
)

// writesOf returns the non-GET requests the fake API received.
func writesOf(f *fakeAPI) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.requests {
		if !strings.HasPrefix(r, "GET ") {
			out = append(out, r)
		}
	}
	return out
}

// lastBody returns the body of the last request.
func lastBody(f *fakeAPI) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bodies[len(f.bodies)-1]
}

func toolAnnotations(t *testing.T, h http.Handler) map[string]map[string]any {
	t.Helper()
	got := map[string]map[string]any{}
	for _, tl := range rpc(t, h, "tools/list", map[string]any{})["tools"].([]any) {
		m := tl.(map[string]any)
		ann, _ := m["annotations"].(map[string]any)
		if ann == nil {
			ann = map[string]any{}
		}
		ann["_description"] = m["description"]
		got[m["name"].(string)] = ann
	}
	return got
}

// expectRefused calls a tool, expects a tool error containing want, and no write request.
func expectRefused(t *testing.T, h http.Handler, f *fakeAPI, tool string, args map[string]any, want string) {
	t.Helper()
	text, isErr := callTool(t, h, tool, args)
	if !isErr || !strings.Contains(text, want) {
		t.Errorf("%s %v: got %q (isErr=%v), want error containing %q", tool, args, text, isErr, want)
	}
	if w := writesOf(f); len(w) != 0 {
		t.Errorf("%s %v: write requests sent: %v", tool, args, w)
	}
}

func TestConnectorIAMToolGating(t *testing.T) {
	reads := []string{"get_connector", "list_connector_tokens", "list_service_accounts", "get_service_account", "list_service_account_tokens"}
	writes := []string{"create_connector", "update_connector"}
	deletes := []string{"delete_connector"}
	iam := []string{"create_connector_token", "delete_connector_token", "create_service_account", "update_service_account",
		"delete_service_account", "create_service_account_token", "delete_service_account_token"}
	cases := []struct {
		name string
		cfg  tools.Config
		on   [][]string
		off  [][]string
	}{
		{"none", tools.Config{}, [][]string{reads}, [][]string{writes, deletes, iam}},
		{"writes", tools.Config{EnableWrites: true}, [][]string{reads, writes}, [][]string{deletes, iam}},
		{"deletes", tools.Config{EnableDeletes: true}, [][]string{reads, deletes}, [][]string{writes, iam}},
		{"iam", tools.Config{EnableIAM: true}, [][]string{reads, iam}, [][]string{writes, deletes}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := setupWith(t, nil, tc.cfg)
			got := toolAnnotations(t, h)
			for _, group := range tc.on {
				for _, n := range group {
					if _, ok := got[n]; !ok {
						t.Errorf("missing %s", n)
					}
				}
			}
			for _, group := range tc.off {
				for _, n := range group {
					if _, ok := got[n]; ok {
						t.Errorf("%s registered without its switch", n)
					}
				}
			}
			for _, n := range reads {
				if got[n]["readOnlyHint"] != true {
					t.Errorf("%s not read-only: %v", n, got[n])
				}
			}
		})
	}
	got := toolAnnotations(t, func() http.Handler { h, _ := setupWith(t, nil, allSwitches); return h }())
	for _, n := range []string{"delete_connector", "delete_connector_token", "delete_service_account", "delete_service_account_token", "update_connector", "update_service_account"} {
		if got[n]["destructiveHint"] != true {
			t.Errorf("%s destructiveHint = %v", n, got[n]["destructiveHint"])
		}
	}
	for _, n := range []string{"create_service_account", "update_service_account", "create_service_account_token"} {
		if d, _ := got[n]["_description"].(string); !strings.Contains(d, "full organization rights") {
			t.Errorf("%s description lacks the admin warning: %q", n, d)
		}
	}
	// Gated tools are not callable without their switch.
	h, f := setupWith(t, nil, tools.Config{EnableWrites: true, EnableDeletes: true})
	if rec := rpcRaw(t, h, "tools/call", map[string]any{"name": "create_service_account", "arguments": map[string]any{"name": "x", "role": "admin"}}); !strings.Contains(rec, "error") {
		t.Errorf("create_service_account callable without EnableIAM: %s", rec)
	}
	if len(f.requests) != 0 {
		t.Errorf("requests = %v", f.requests)
	}
}

// --- connectors ---

func connectorJSON(name string, sshSocketID, sshSocketName string) string {
	c := map[string]any{"connector_id": connID, "name": name, "description": "d",
		"tailscale_auth_key": map[string]any{"id": "k1", "key": "tskey-auth-READBACK"}}
	if sshSocketID != "" {
		c["built_in_ssh_service_enabled"] = true
		b := map[string]any{"socket_id": sshSocketID}
		if sshSocketName != "" {
			b["name"] = sshSocketName
		}
		c["built_in_ssh_service"] = b
	} else {
		c["built_in_ssh_service_enabled"] = false
	}
	b, _ := json.Marshal(c)
	return string(b)
}

func TestCreateConnector(t *testing.T) {
	h, f := setupWith(t, map[string]fakeResponse{"POST /connector": {body: `{"connector_id":"` + connID + `","name":"c1",` +
		`"tailscale_auth_key":{"id":"kid","key":"tskey-auth-ONCE","expires":"2030-01-01T00:00:00Z"}}`}}, tools.Config{EnableWrites: true})
	out := callJSON(t, h, "create_connector", map[string]any{"name": "c1", "description": "desc", "built_in_ssh_service_enabled": true})
	expect(t, f.last(), "POST /connector?", lastBody(f), `{"name":"c1","description":"desc","built_in_ssh_service_enabled":true}`)
	expect(t, out["tailscale_auth_key"], "tskey-auth-ONCE", out["tailscale_key_expires"], "2030-01-01T00:00:00Z", dig(out, "connector", "connector_id"), connID)
	if n, _ := out["note"].(string); !strings.Contains(n, "Do not log or share") || !strings.Contains(n, "once") {
		t.Errorf("note = %q", n)
	}

	h, f = setupWith(t, map[string]fakeResponse{"POST /connector": {body: `{"connector_id":"` + connID + `","name":"c2"}`}}, tools.Config{EnableWrites: true})
	out = callJSON(t, h, "create_connector", map[string]any{"name": "c2"})
	expect(t, lastBody(f), `{"name":"c2","built_in_ssh_service_enabled":false}`, out["tailscale_auth_key"], nil, out["note"], nil)

	h, f = setupWith(t, nil, tools.Config{EnableWrites: true})
	for _, n := range []string{"", "Bad", "a_b", "-x"} {
		expectRefused(t, h, f, "create_connector", map[string]any{"name": n}, "name must be")
	}
}

func TestGetConnectorNeverShowsAuthKey(t *testing.T) {
	h, f := setup(t, map[string]fakeResponse{"GET " + connPath: {body: connectorJSON("c1", socketID, "c1-ssh")}})
	text, isErr := callTool(t, h, "get_connector", map[string]any{"connector_id": connID})
	if isErr || strings.Contains(text, "READBACK") || !strings.Contains(text, socketID) || !strings.Contains(text, `"name":"c1"`) {
		t.Errorf("get_connector = %s", text)
	}
	if _, isErr := callTool(t, h, "get_connector", map[string]any{"connector_id": "../x"}); !isErr {
		t.Errorf("non-UUID accepted")
	}
	if len(f.requests) != 1 {
		t.Errorf("requests = %v", f.requests)
	}
}

func TestUpdateConnectorPartial(t *testing.T) {
	routes := map[string]fakeResponse{
		"GET " + connPath: {body: connectorJSON("c1", "", "")},
		"PUT /connector":  {body: `{"connector_id":"` + connID + `","name":"c1"}`},
	}
	for _, tc := range []struct {
		args map[string]any
		body string
	}{
		{map[string]any{"description": "new"}, `{"connector_id":"` + connID + `","description":"new"}`},
		{map[string]any{"description": ""}, `{"connector_id":"` + connID + `","description":""}`},
		{map[string]any{"name": "c9"}, `{"connector_id":"` + connID + `","name":"c9"}`},
		{map[string]any{"built_in_ssh_service_enabled": true}, `{"connector_id":"` + connID + `","built_in_ssh_service_enabled":true}`},
		// Already disabled: nothing is deleted, so the delete switch is not needed.
		{map[string]any{"built_in_ssh_service_enabled": false}, `{"connector_id":"` + connID + `","built_in_ssh_service_enabled":false}`},
	} {
		h, f := setupWith(t, routes, tools.Config{EnableWrites: true})
		tc.args["connector_id"] = connID
		callJSON(t, h, "update_connector", tc.args)
		if len(f.requests) != 2 || f.requests[0] != "GET "+connPath+"?" || f.requests[1] != "PUT /connector?" {
			t.Errorf("%v: requests = %v", tc.args, f.requests)
		}
		expect(t, f.bodies[1], tc.body)
	}

	h, f := setupWith(t, routes, tools.Config{EnableWrites: true})
	expectRefused(t, h, f, "update_connector", map[string]any{"connector_id": connID}, "nothing to change")
	expectRefused(t, h, f, "update_connector", map[string]any{"connector_id": connID, "name": "border0-mcp"}, "protected")
	expectRefused(t, h, f, "update_connector", map[string]any{"connector_id": connID, "name": "Bad_Name"}, "name must be")
	expectRefused(t, h, f, "update_connector", map[string]any{"connector_id": "nope", "description": "x"}, "UUID")

	h, f = setupWith(t, map[string]fakeResponse{"GET " + connPath: {body: connectorJSON("border0-mcp", "", "")}}, tools.Config{EnableWrites: true})
	expectRefused(t, h, f, "update_connector", map[string]any{"connector_id": connID, "description": "x"}, "protected")
}

func TestUpdateConnectorDisablingSSHDeletesSocket(t *testing.T) {
	off := map[string]any{"connector_id": connID, "built_in_ssh_service_enabled": false}
	routes := map[string]fakeResponse{
		"GET " + connPath:         {body: connectorJSON("c1", socketID, "c1-ssh")},
		"PUT /connector":          {body: `{"connector_id":"` + connID + `","name":"c1"}`},
		"GET /socket/" + socketID: {body: `{"socket_id":"` + socketID + `","name":"border0-mcp"}`},
	}
	// Without the delete switch.
	h, f := setupWith(t, routes, tools.Config{EnableWrites: true})
	expectRefused(t, h, f, "update_connector", off, "deletes are disabled")

	// Protected built-in socket, by id or by name.
	h, f = setupWith(t, routes, tools.Config{EnableWrites: true, EnableDeletes: true, ProtectedNames: []string{socketID}})
	expectRefused(t, h, f, "update_connector", off, "protected")
	h, f = setupWith(t, routes, tools.Config{EnableWrites: true, EnableDeletes: true, ProtectedNames: []string{"c1-ssh"}})
	expectRefused(t, h, f, "update_connector", off, "protected")
	// Name missing in the connector: looked up from the socket.
	noName := map[string]fakeResponse{"GET " + connPath: {body: connectorJSON("c1", socketID, "")}, "GET /socket/" + socketID: routes["GET /socket/"+socketID]}
	h, f = setupWith(t, noName, tools.Config{EnableWrites: true, EnableDeletes: true})
	expectRefused(t, h, f, "update_connector", off, "protected")

	h, f = setupWith(t, routes, tools.Config{EnableWrites: true, EnableDeletes: true})
	out := callJSON(t, h, "update_connector", off)
	expect(t, f.last(), "PUT /connector?", lastBody(f), `{"connector_id":"`+connID+`","built_in_ssh_service_enabled":false}`)
	if n, _ := out["note"].(string); !strings.Contains(n, "deleted") {
		t.Errorf("out = %v", out)
	}
}

func TestDeleteConnector(t *testing.T) {
	cases := []struct {
		name, conn string
		cfg        tools.Config
		confirm    string
		want       string
	}{
		{"protected connector", connectorJSON("border0-mcp", "", ""), allSwitches, "border0-mcp", "protected"},
		{"protected socket", connectorJSON("c1", socketID, "border0-mcp"), allSwitches, "c1", "protected"},
		{"wrong confirm", connectorJSON("c1", "", ""), allSwitches, "c2", "confirm_name"},
		{"missing confirm", connectorJSON("c1", "", ""), allSwitches, "", "confirm_name"},
	}
	for _, tc := range cases {
		h, f := setupWith(t, map[string]fakeResponse{"GET " + connPath: {body: tc.conn}}, tc.cfg)
		expectRefused(t, h, f, "delete_connector", map[string]any{"connector_id": connID, "confirm_name": tc.confirm}, tc.want)
	}
	h, f := setupWith(t, map[string]fakeResponse{"GET " + connPath: {body: connectorJSON("c1", socketID, "c1-ssh")}, "DELETE " + connPath: {status: 204},
		"GET " + connPath + "/sockets": {body: `{"list":[{"socket_id":"` + socketID + `","name":"c1-ssh"}]}`}},
		tools.Config{EnableDeletes: true})
	out := callJSON(t, h, "delete_connector", map[string]any{"connector_id": connID, "confirm_name": "c1"})
	expect(t, f.last(), "DELETE "+connPath+"?", lastBody(f), "", out["deleted"], true, out["name"], "c1")
	if n, _ := out["note"].(string); !strings.Contains(n, "Sockets that used this connector") {
		t.Errorf("note = %q", n)
	}
}

// --- connector tokens ---

func futureRFC3339() (string, int64) {
	ts := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	return ts.Format(time.RFC3339), ts.Unix()
}

func TestListConnectorTokensMetadataOnly(t *testing.T) {
	h, _ := setup(t, map[string]fakeResponse{"GET " + connPath + "/tokens": {body: `{"list":[{"id":"` + tokID + `","name":"t1","token":"` + secret1 +
		`","created_by":"a@b.c","created_at":"2025-01-01T00:00:00Z","expires_at":"2030-01-01T00:00:00Z"}],"connector":{"name":"c1"}}`}})
	text, isErr := callTool(t, h, "list_connector_tokens", map[string]any{"connector_id": connID})
	if isErr || strings.Contains(text, secret1) || strings.Contains(text, "redacted") {
		t.Fatalf("list = %s", text)
	}
	var out map[string]any
	_ = json.Unmarshal([]byte(text), &out)
	item := out["items"].([]any)[0].(map[string]any)
	expect(t, item["id"], tokID, item["name"], "t1", item["created_by"], "a@b.c", item["expires_at"], "2030-01-01T00:00:00Z", item["token"], nil, out["count"], 1)
}

func TestCreateConnectorToken(t *testing.T) {
	exp, unix := futureRFC3339()
	routes := map[string]fakeResponse{
		"GET " + connPath:       {body: connectorJSON("c1", "", "")},
		"POST /connector/token": {body: `{"token":"` + secret1 + `","id":"` + tokID + `","name":"t1","created_at":"C","expires_at":"` + exp + `"}`},
	}
	h, f := setupWith(t, routes, tools.Config{EnableIAM: true})
	out := callJSON(t, h, "create_connector_token", map[string]any{"connector_id": connID, "name": "t1", "expires_at": exp})
	expect(t, f.last(), "POST /connector/token?", lastBody(f), `{"connector_id":"`+connID+`","name":"t1","expires_at":`+strconv.FormatInt(unix, 10)+`}`)
	expect(t, out["token"], secret1, out["id"], tokID, out["name"], "t1", out["expires_at"], exp)

	h, f = setupWith(t, routes, tools.Config{EnableIAM: true})
	callJSON(t, h, "create_connector_token", map[string]any{"connector_id": connID, "name": "t1", "no_expiry": true})
	expect(t, lastBody(f), `{"connector_id":"`+connID+`","name":"t1"}`)

	h, f = setupWith(t, routes, tools.Config{EnableIAM: true})
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"name": "t1"}, "expiry is required"},
		{map[string]any{"name": "t1", "no_expiry": false}, "expiry is required"},
		{map[string]any{"name": "t1", "no_expiry": true, "expires_at": exp}, "not both"},
		{map[string]any{"name": "t1", "expires_at": past}, "in the future"},
		{map[string]any{"name": "t1", "expires_at": "2030-01-01"}, "RFC3339"},
		{map[string]any{"name": "T 1", "no_expiry": true}, "name must be"},
	} {
		tc.args["connector_id"] = connID
		expectRefused(t, h, f, "create_connector_token", tc.args, tc.want)
	}

	h, f = setupWith(t, map[string]fakeResponse{"GET " + connPath: {body: connectorJSON("border0-mcp", "", "")}}, tools.Config{EnableIAM: true})
	expectRefused(t, h, f, "create_connector_token", map[string]any{"connector_id": connID, "name": "t1", "no_expiry": true}, "protected")

	h, _ = setupWith(t, map[string]fakeResponse{"GET " + connPath: routes["GET "+connPath], "POST /connector/token": {status: 403, body: `{"error_message":"forbidden"}`}}, tools.Config{EnableIAM: true})
	if text, isErr := callTool(t, h, "create_connector_token", map[string]any{"connector_id": connID, "name": "t1", "no_expiry": true}); !isErr || !strings.Contains(text, "BORDER0_TOKEN needs the admin role") {
		t.Errorf("403: %q", text)
	}
}

func TestDeleteConnectorToken(t *testing.T) {
	routes := map[string]fakeResponse{
		"GET " + connPath:                        {body: connectorJSON("c1", "", "")},
		"GET " + connPath + "/tokens":            {body: `{"list":[{"id":"` + tokID + `","name":"t1"}]}`},
		"DELETE " + connPath + "/token/" + tokID: {status: 204},
	}
	h, f := setupWith(t, routes, tools.Config{EnableIAM: true})
	expectRefused(t, h, f, "delete_connector_token", map[string]any{"connector_id": connID, "token_id": saID, "confirm_name": "t1"}, "no token with id")
	expectRefused(t, h, f, "delete_connector_token", map[string]any{"connector_id": connID, "token_id": tokID, "confirm_name": "c1"}, "confirm_name")
	expectRefused(t, h, f, "delete_connector_token", map[string]any{"connector_id": connID, "token_id": "", "confirm_name": "t1"}, "token_id")
	out := callJSON(t, h, "delete_connector_token", map[string]any{"connector_id": connID, "token_id": tokID, "confirm_name": "t1"})
	expect(t, f.last(), "DELETE "+connPath+"/token/"+tokID+"?", out["deleted"], true, out["name"], "t1")

	routes["GET "+connPath] = fakeResponse{body: connectorJSON("border0-mcp", "", "")}
	h, f = setupWith(t, routes, tools.Config{EnableIAM: true})
	expectRefused(t, h, f, "delete_connector_token", map[string]any{"connector_id": connID, "token_id": tokID, "confirm_name": "t1"}, "protected")
}

// --- service accounts ---

func saJSON(name, role, desc string, active bool) string {
	b, _ := json.Marshal(map[string]any{"service_account_id": saID, "name": name, "role": role, "description": desc, "active": active, "created_at": "C"})
	return string(b)
}

func TestListAndGetServiceAccounts(t *testing.T) {
	h, f := setup(t, map[string]fakeResponse{
		"GET " + saPath:                 {body: `{"list":[` + saJSON("sa1", "admin", "d", true) + `],"pagination":{"page":2}}`},
		"GET " + saPath + "/sa1":        {body: saJSON("sa1", "member", "d", false)},
		"GET " + saPath + "/sa1/tokens": {body: `{"list":[{"id":"` + tokID + `","name":"t1","token":"` + secret1 + `","expires_at":"E"}]}`},
	})
	out := callJSON(t, h, "list_service_accounts", map[string]any{"search": "s a", "page": 2, "page_size": 500})
	expect(t, f.last(), "GET "+saPath+"?page=2&page_size=100&search=s+a", dig(out, "pagination", "page"), 2)
	sa := out["service_accounts"].([]any)[0].(map[string]any)
	expect(t, sa["name"], "sa1", sa["role"], "admin", sa["active"], true, sa["service_account_id"], saID)

	out = callJSON(t, h, "get_service_account", map[string]any{"name": "sa1"})
	expect(t, out["role"], "member", out["active"], false)

	text, _ := callTool(t, h, "list_service_account_tokens", map[string]any{"name": "sa1"})
	if strings.Contains(text, secret1) || strings.Contains(text, "redacted") || !strings.Contains(text, tokID) || !strings.Contains(text, `"name":"t1"`) {
		t.Errorf("tokens = %s", text)
	}
}

func TestCreateServiceAccount(t *testing.T) {
	h, f := setupWith(t, map[string]fakeResponse{"POST " + saPath: {body: saJSON("sa1", "read only", "d", true)}}, tools.Config{EnableIAM: true})
	out := callJSON(t, h, "create_service_account", map[string]any{"name": "sa1", "description": "d", "role": "read only"})
	expect(t, f.last(), "POST "+saPath+"?", lastBody(f), `{"name":"sa1","description":"d","role":"read only"}`, dig(out, "service_account", "active"), true)
	if len(f.requests) != 1 {
		t.Errorf("requests = %v", f.requests)
	}

	h, f = setupWith(t, map[string]fakeResponse{
		"POST " + saPath:         {body: saJSON("sa1", "member", "d", true)},
		"PUT " + saPath + "/sa1": {body: saJSON("sa1", "member", "d", false)},
	}, tools.Config{EnableIAM: true})
	out = callJSON(t, h, "create_service_account", map[string]any{"name": "sa1", "description": "d", "role": "member", "active": false})
	expect(t, len(f.requests), 2, f.last(), "PUT "+saPath+"/sa1?", lastBody(f), `{"description":"d","role":"member","active":false}`, dig(out, "service_account", "active"), false)

	h, _ = setupWith(t, map[string]fakeResponse{
		"POST " + saPath:         {body: saJSON("sa1", "member", "", true)},
		"PUT " + saPath + "/sa1": {status: 500, body: `{"error_message":"boom"}`},
	}, tools.Config{EnableIAM: true})
	text, isErr := callTool(t, h, "create_service_account", map[string]any{"name": "sa1", "role": "member", "active": false})
	if !isErr || !strings.Contains(text, "was created and is ACTIVE") || !strings.Contains(text, "boom") {
		t.Errorf("failed deactivate: %q", text)
	}

	h, _ = setupWith(t, map[string]fakeResponse{"POST " + saPath: {status: 403, body: `{"error_message":"forbidden"}`}}, tools.Config{EnableIAM: true})
	if text, _ := callTool(t, h, "create_service_account", map[string]any{"name": "sa1", "role": "admin"}); !strings.Contains(text, "BORDER0_TOKEN needs the admin role") {
		t.Errorf("403: %q", text)
	}

	h, f = setupWith(t, nil, tools.Config{EnableIAM: true})
	expectRefused(t, h, f, "create_service_account", map[string]any{"name": "sa1", "role": "owner"}, "role must be one of")
	expectRefused(t, h, f, "create_service_account", map[string]any{"name": "sa1", "role": "Admin"}, "role must be one of")
	expectRefused(t, h, f, "create_service_account", map[string]any{"name": "SA 1", "role": "admin"}, "name must be")
}

func TestUpdateServiceAccountMergesCurrentValues(t *testing.T) {
	routes := map[string]fakeResponse{
		"GET " + saPath + "/sa1": {body: saJSON("sa1", "admin", "keep", false)},
		"PUT " + saPath + "/sa1": {body: saJSON("sa1", "member", "keep", false)},
	}
	for _, tc := range []struct {
		args map[string]any
		body string
	}{
		{map[string]any{"role": "member"}, `{"description":"keep","role":"member","active":false}`},
		{map[string]any{"description": ""}, `{"description":"","role":"admin","active":false}`},
		{map[string]any{"active": true}, `{"description":"keep","role":"admin","active":true}`},
		{map[string]any{"description": "n", "role": "read only", "active": false}, `{"description":"n","role":"read only","active":false}`},
	} {
		h, f := setupWith(t, routes, tools.Config{EnableIAM: true})
		tc.args["name"] = "sa1"
		callJSON(t, h, "update_service_account", tc.args)
		expect(t, len(f.requests), 2, f.last(), "PUT "+saPath+"/sa1?", lastBody(f), tc.body)
	}
	h, f := setupWith(t, routes, tools.Config{EnableIAM: true})
	expectRefused(t, h, f, "update_service_account", map[string]any{"name": "sa1"}, "nothing to change")
	expectRefused(t, h, f, "update_service_account", map[string]any{"name": "sa1", "role": "root"}, "role must be one of")

	h, f = setupWith(t, routes, tools.Config{EnableIAM: true, ProtectedNames: []string{"sa1"}})
	expectRefused(t, h, f, "update_service_account", map[string]any{"name": "sa1", "active": true}, "protected")
	h, f = setupWith(t, routes, tools.Config{EnableIAM: true, ProtectedNames: []string{saID}})
	expectRefused(t, h, f, "update_service_account", map[string]any{"name": "sa1", "active": true}, "protected")

	// Current role/active missing: a full replacement would lose them.
	h, f = setupWith(t, map[string]fakeResponse{"GET " + saPath + "/sa1": {body: `{"name":"sa1"}`}}, tools.Config{EnableIAM: true})
	expectRefused(t, h, f, "update_service_account", map[string]any{"name": "sa1", "description": "x"}, "refusing")
}

func TestDeleteServiceAccount(t *testing.T) {
	routes := map[string]fakeResponse{
		"GET " + saPath + "/sa1":    {body: saJSON("sa1", "admin", "", true)},
		"DELETE " + saPath + "/sa1": {status: 204},
	}
	h, f := setupWith(t, routes, tools.Config{EnableIAM: true, ProtectedNames: []string{"sa1"}})
	expectRefused(t, h, f, "delete_service_account", map[string]any{"name": "sa1", "confirm_name": "sa1"}, "protected")
	h, f = setupWith(t, routes, tools.Config{EnableIAM: true})
	expectRefused(t, h, f, "delete_service_account", map[string]any{"name": "sa1", "confirm_name": "sa2"}, "confirm_name")
	out := callJSON(t, h, "delete_service_account", map[string]any{"name": "sa1", "confirm_name": "sa1"})
	expect(t, f.last(), "DELETE "+saPath+"/sa1?", out["deleted"], true)
}

func TestServiceAccountTokens(t *testing.T) {
	exp, unix := futureRFC3339()
	routes := map[string]fakeResponse{
		"GET " + saPath + "/sa1":                    {body: saJSON("sa1", "admin", "", true)},
		"POST " + saPath + "/sa1/tokens":            {body: `{"token":"` + secret1 + `","id":"` + tokID + `","name":"t1","created_at":"C"}`},
		"GET " + saPath + "/sa1/tokens":             {body: `{"list":[{"id":"` + tokID + `","name":"t1"}]}`},
		"DELETE " + saPath + "/sa1/tokens/" + tokID: {status: 204},
	}
	h, f := setupWith(t, routes, tools.Config{EnableIAM: true})
	out := callJSON(t, h, "create_service_account_token", map[string]any{"name": "sa1", "token_name": "t1", "expires_at": exp})
	expect(t, f.last(), "POST "+saPath+"/sa1/tokens?", lastBody(f), `{"name":"t1","expires_at":`+strconv.FormatInt(unix, 10)+`}`,
		out["token"], secret1, out["id"], tokID, out["role"], "admin")
	callJSON(t, h, "create_service_account_token", map[string]any{"name": "sa1", "token_name": "t1", "no_expiry": true})
	expect(t, lastBody(f), `{"name":"t1"}`)

	h, f = setupWith(t, routes, tools.Config{EnableIAM: true})
	expectRefused(t, h, f, "create_service_account_token", map[string]any{"name": "sa1", "token_name": "t1"}, "expiry is required")
	expectRefused(t, h, f, "delete_service_account_token", map[string]any{"name": "sa1", "token_id": "nope", "confirm_name": "t1"}, "no token with id")
	expectRefused(t, h, f, "delete_service_account_token", map[string]any{"name": "sa1", "token_id": tokID, "confirm_name": "sa1"}, "confirm_name")
	out = callJSON(t, h, "delete_service_account_token", map[string]any{"name": "sa1", "token_id": tokID, "confirm_name": "t1"})
	expect(t, f.last(), "DELETE "+saPath+"/sa1/tokens/"+tokID+"?", out["deleted"], true, out["name"], "t1")

	h, f = setupWith(t, routes, tools.Config{EnableIAM: true, ProtectedNames: []string{"sa1"}})
	expectRefused(t, h, f, "create_service_account_token", map[string]any{"name": "sa1", "token_name": "t1", "no_expiry": true}, "protected")
	expectRefused(t, h, f, "delete_service_account_token", map[string]any{"name": "sa1", "token_id": tokID, "confirm_name": "t1"}, "protected")
}
