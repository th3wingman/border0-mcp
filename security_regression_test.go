package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/th3wingman/border0-mcp/internal/tools"
)

func TestUpdateSocketKeepsAPIErrorWithEmptyLegacyPassword(t *testing.T) {
	sock := strings.Replace(storedSocket, `"upstream_password":"legacy-pw-secret"`, `"upstream_password":""`, 1)
	routes := updateRoutes(sock)
	routes["PUT /socket/"+socketID] = fakeResponse{status: 409, body: `{"error_message":"socket name already exists"}`}
	h, _ := socketSetup(t, routes)

	text, isErr := callTool(t, h, "update_socket", map[string]any{
		"socket_id_or_name": "web",
		"description":       "new-desc",
	})
	if !isErr {
		t.Fatal("expected tool error")
	}
	if !strings.Contains(text, "socket name already exists") {
		t.Errorf("API error message was wiped out despite no secret: got %q", text)
	}
}

func TestInvalidURLErrorHidesCredentials(t *testing.T) {
	h, _ := socketSetup(t, nil)
	secretPW := "k8s-url-secret-pw-99"
	text, isErr := callTool(t, h, "create_socket", map[string]any{
		"name":          "k8s-sock",
		"socket_type":   "kubernetes",
		"connector_ids": []any{connID},
		"upstream_configuration": map[string]any{
			"kubernetes_service_configuration": map[string]any{
				"kubernetes_service_type": "standard",
				"standard_kubernetes_service_configuration": map[string]any{
					"server": "https://admin:" + secretPW + "@k8s.internal:badport",
				},
			},
		},
	})
	if !isErr {
		t.Fatal("expected validation error")
	}
	if strings.Contains(text, secretPW) {
		t.Errorf("secret password leaked in validation error: %s", text)
	}
}

func TestGetSocketRedactsTLSKeyAndURLCredentials(t *testing.T) {
	tlsKeySecret := "raw-or-der-tls-key-secret-value"
	urlSecret := "url-basic-auth-secret"
	h, _ := setup(t, map[string]fakeResponse{
		"/socket/db-tls": {body: `{"socket_id":"` + socketID + `","name":"db-tls","socket_type":"database"}`},
		"/socket/" + socketID + "/upstream_configurations": {body: `{"list":[{"config":{
			"service_type":"database",
			"database_service_configuration":{
				"database_service_type":"standard",
				"standard_database_service_configuration":{
					"hostname":"db.internal","port":5432,"protocol":"postgres","authentication_type":"tls",
					"tls_auth_configuration":{
						"username":"u","password":"pw","certificate":"cert",
						"key":"` + tlsKeySecret + `"
					}
				}
			},
			"kubernetes_service_configuration":{
				"kubernetes_service_type":"standard",
				"standard_kubernetes_service_configuration":{
					"server":"https://admin:` + urlSecret + `@k8s.internal:6443"
				}
			}
		}}]}`},
		"/socket/" + socketID + "/connectors": {body: `{"list":[]}`},
	})
	text, isErr := callTool(t, h, "get_socket", map[string]any{"socket_id_or_name": "db-tls"})
	if isErr {
		t.Fatal(text)
	}
	if strings.Contains(text, tlsKeySecret) {
		t.Errorf("database tls_auth_configuration.key leaked in get_socket: %s", text)
	}
	if strings.Contains(text, urlSecret) {
		t.Errorf("kubernetes server URL password leaked in get_socket: %s", text)
	}
}

func TestCreateServiceAccountRefusesProtectedName(t *testing.T) {
	h, f := setupWith(t, map[string]fakeResponse{
		"POST " + saPath:                 {body: saJSON("border0-mcp", "member", "d", true)},
		"PUT " + saPath + "/border0-mcp": {body: saJSON("border0-mcp", "member", "d", false)},
	}, tools.Config{EnableIAM: true})
	_, isErr := callTool(t, h, "create_service_account", map[string]any{
		"name":   "border0-mcp",
		"role":   "member",
		"active": false,
	})
	if !isErr || len(writesOf(f)) > 0 {
		t.Errorf("create_service_account wrote to protected name border0-mcp: isErr=%v writes=%v", isErr, writesOf(f))
	}
}

func TestScrubOverlappingSecrets(t *testing.T) {
	h, _ := socketSetup(t, map[string]fakeResponse{
		"POST /socket": {status: 400, body: `{"error_message":"rejected header Bearer tok1-SUPER-SECRET-SUFFIX"}`},
	})
	text, isErr := callTool(t, h, "create_socket", map[string]any{
		"name":          "http-sock",
		"socket_type":   "http",
		"connector_ids": []any{connID},
		"upstream_configuration": map[string]any{
			"http_service_configuration": map[string]any{
				"http_service_type": "standard",
				"standard_http_service_configuration": map[string]any{
					"hostname":    "10.0.0.1",
					"port":        80,
					"scheme":      "http",
					"host_header": "app.internal",
					"headers": []any{
						map[string]any{"key": "X-Short", "value": "Bearer tok1"},
						map[string]any{"key": "Authorization", "value": "Bearer tok1-SUPER-SECRET-SUFFIX"},
					},
				},
			},
		},
	})
	if !isErr {
		t.Fatal("expected error")
	}
	if strings.Contains(text, "SUPER-SECRET-SUFFIX") {
		t.Errorf("longer secret suffix leaked because shorter secret matched first: %s", text)
	}
}

func TestBlankProtectedNamesKeepsDefault(t *testing.T) {
	cfg := configFromEnv(fakeEnv(map[string]string{"BORDER0_MCP_PROTECTED_NAMES": " , "}))
	cfg.EnableDeletes = true
	h, f := setupWith(t, map[string]fakeResponse{
		"GET /socket/border0-mcp":    {body: `{"socket_id":"` + socketID + `","name":"border0-mcp"}`},
		"DELETE /socket/" + socketID: {status: 204},
	}, cfg)
	_, isErr := callTool(t, h, "delete_socket", map[string]any{
		"socket_id_or_name": "border0-mcp",
		"confirm_name":      "border0-mcp",
	})
	if !isErr || len(writesOf(f)) > 0 {
		t.Errorf("border0-mcp was deleted when BORDER0_MCP_PROTECTED_NAMES=' , ': writes=%v", writesOf(f))
	}
}

// The MCP SDK rejects a stringified object before the handler runs, and quotes it.
func TestStringifiedConfigIsNotEchoed(t *testing.T) {
	h, _ := socketSetup(t, nil)
	text, isErr := callTool(t, h, "create_socket", map[string]any{"name": "a", "socket_type": "vnc", "connector_ids": []any{connID},
		"upstream_configuration": `{"password":"hunter22"}`})
	if !isErr || strings.Contains(text, "hunter22") || !strings.Contains(text, "upstream_configuration") || !strings.Contains(text, `want "object"`) {
		t.Errorf("isErr=%v %s", isErr, text)
	}
}

func TestErrorsHideCredentialsQuotedByTheAPI(t *testing.T) {
	h, _ := setup(t, map[string]fakeResponse{"/socket/web": {status: 400, body: `{"error_message":"cannot reach https://u:pw-secret@h/x"}`}})
	if text, isErr := callTool(t, h, "get_socket", map[string]any{"socket_id_or_name": "web"}); !isErr || strings.Contains(text, "pw-secret") || !strings.Contains(text, "HTTP 400") {
		t.Errorf("isErr=%v %s", isErr, text)
	}
	h, _ = writeSetup(t, map[string]fakeResponse{"POST /socket": {status: 400, body: `{"error_message":"bad password fake-vnc-pw"}`}}, sandboxEnv)
	if text, isErr := callTool(t, h, "create_sandbox_socket", map[string]any{"target": "vnc", "connector_id": connID}); !isErr || strings.Contains(text, "fake-vnc-pw") {
		t.Errorf("isErr=%v %s", isErr, text)
	}
}

func TestDeletesRefuseIncompleteState(t *testing.T) {
	h, f := writeSetup(t, map[string]fakeResponse{"GET /socket/" + socketID: {body: `{"socket_id":"` + socketID + `","tags":{"managed_by":"border0-mcp","sandbox":"true"}}`}}, nil)
	expectRefused(t, h, f, "delete_sandbox_socket", map[string]any{"socket_id_or_name": socketID}, "no name")
	h, f = setupWith(t, map[string]fakeResponse{"GET " + connPath: {body: `{"connector_id":"` + connID + `","name":"c1"}`}}, tools.Config{EnableWrites: true})
	expectRefused(t, h, f, "update_connector", map[string]any{"connector_id": connID, "built_in_ssh_service_enabled": false}, "deletes are disabled")
}

func TestSandboxCreateRefusesProtectedName(t *testing.T) {
	h, f := writeSetup(t, nil, sandboxEnv)
	expectRefused(t, h, f, "create_sandbox_socket", map[string]any{"target": "tcp", "connector_id": connID, "name": "border0-mcp"}, "protected")
}

func TestDeleteConnectorProtectsAttachedSockets(t *testing.T) {
	del := map[string]any{"connector_id": connID, "confirm_name": "c1"}
	for want, sockets := range map[string]fakeResponse{
		"protected":        {body: `{"list":[{"socket_id":"` + socketID + `","name":"border0-mcp"}]}`},
		"could not be":     {status: 403, body: `{"error_message":"forbidden"}`},
		"did not return":   {body: `{}`},
		"without id or na": {body: `{"list":[{"socket_id":"` + socketID + `"}]}`},
	} {
		h, f := setupWith(t, map[string]fakeResponse{"GET " + connPath: {body: connectorJSON("c1", "", "")}, "GET " + connPath + "/sockets": sockets,
			"DELETE " + connPath: {status: 204}}, tools.Config{EnableDeletes: true})
		expectRefused(t, h, f, "delete_connector", del, want)
	}
}

func TestAPIErrorsQuotingPartsOfSecrets(t *testing.T) {
	create := func(server, apiError string) string {
		body, _ := json.Marshal(map[string]any{"error_message": apiError})
		h, _ := socketSetup(t, map[string]fakeResponse{"POST /socket": {status: 400, body: string(body)}})
		text, isErr := callTool(t, h, "create_socket", map[string]any{"name": "k8s", "socket_type": "kubernetes", "connector_ids": []any{connID},
			"upstream_configuration": map[string]any{"kubernetes_service_configuration": map[string]any{"kubernetes_service_type": "standard",
				"standard_kubernetes_service_configuration": map[string]any{"server": server, "token": strings.Repeat("longtoken-", 40)}}}})
		if !isErr {
			t.Fatal(text)
		}
		return text
	}
	if text := create("https://admin:pw%2Dsecret@k8s.internal:6443", "bad password pw-secret or pw%2Dsecret"); strings.Contains(text, "secret") {
		t.Errorf("password alone: %s", text)
	}
	// The message is cut at 300 bytes, in the middle of the token.
	if text := create("https://k8s.internal", "rejected token "+strings.Repeat("longtoken-", 40)); strings.Contains(text, "longtoken") {
		t.Errorf("truncated token: %s", text)
	}
}
