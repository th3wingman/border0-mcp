package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/th3wingman/border0-mcp/internal/tools"
)

const conn2 = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff"

func socketSetup(t *testing.T, routes map[string]fakeResponse) (http.Handler, *fakeAPI) {
	return setupWith(t, routes, tools.Config{EnableWrites: true, EnableDeletes: true})
}

// jsonEqual compares a recorded request body with the wanted JSON text.
func jsonEqual(t *testing.T, got, want string) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal([]byte(got), &g); err != nil {
		t.Fatalf("body %q: %v", got, err)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("want %q: %v", want, err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Errorf("body mismatch\n got: %s\nwant: %s", got, want)
	}
}

func writes(f *fakeAPI) []string {
	var out []string
	for _, r := range f.requests {
		if !strings.HasPrefix(r, "GET ") {
			out = append(out, r)
		}
	}
	return out
}

func toolNames(t *testing.T, h http.Handler) map[string]map[string]any {
	got := map[string]map[string]any{}
	for _, tl := range rpc(t, h, "tools/list", map[string]any{})["tools"].([]any) {
		m := tl.(map[string]any)
		got[m["name"].(string)] = m
	}
	return got
}

func TestSocketToolGatingAndListing(t *testing.T) {
	socketTools := []string{"get_socket_config_schema", "create_socket", "update_socket", "delete_socket"}
	for _, tc := range []struct {
		cfg  tools.Config
		want map[string]bool
	}{
		{tools.Config{}, map[string]bool{}},
		{tools.Config{EnableWrites: true}, map[string]bool{"get_socket_config_schema": true, "create_socket": true, "update_socket": true}},
		{tools.Config{EnableDeletes: true}, map[string]bool{"delete_socket": true}},
		{tools.Config{EnableIAM: true}, map[string]bool{}},
	} {
		h, _ := setupWith(t, nil, tc.cfg)
		got := toolNames(t, h)
		for _, n := range socketTools {
			if _, ok := got[n]; ok != tc.want[n] {
				t.Errorf("%+v: %s registered = %v", tc.cfg, n, ok)
			}
		}
	}
	h, _ := socketSetup(t, nil)
	got := toolNames(t, h)
	ann := func(n string) map[string]any { return got[n]["annotations"].(map[string]any) }
	expect(t, ann("get_socket_config_schema")["readOnlyHint"], true,
		ann("create_socket")["destructiveHint"], false,
		ann("update_socket")["destructiveHint"], true, ann("update_socket")["idempotentHint"], true,
		ann("delete_socket")["destructiveHint"], true)
	for _, n := range []string{"create_socket", "update_socket"} {
		uc := dig(got[n], "inputSchema", "properties", "upstream_configuration").(map[string]any)
		if uc["type"] != "object" || uc["properties"] != nil || !strings.Contains(uc["description"].(string), "get_socket_config_schema") {
			t.Errorf("%s upstream_configuration schema = %v", n, uc)
		}
		b, _ := json.Marshal(got[n]["inputSchema"])
		if len(b) > 3000 || strings.Contains(string(b), "ssh_authentication_type") {
			t.Errorf("%s input schema too big or embeds the config schema (%d bytes)", n, len(b))
		}
	}
	// Calling a gated tool without its switch fails.
	h, _ = setupWith(t, nil, tools.Config{EnableWrites: true})
	if rec := rpcRaw(t, h, "tools/call", map[string]any{"name": "delete_socket", "arguments": map[string]any{}}); !strings.Contains(rec, "error") {
		t.Errorf("delete_socket callable without EnableDeletes: %s", rec)
	}
}

func TestGetSocketConfigSchema(t *testing.T) {
	h, f := socketSetup(t, nil)
	for _, st := range []string{"ssh", "http", "database", "tls", "vnc", "rdp", "subnet_router", "exit_node", "snowflake", "elasticsearch", "kubernetes", "aws_s3"} {
		text, isErr := callTool(t, h, "get_socket_config_schema", map[string]any{"socket_type": st})
		if isErr || strings.Contains(text, "[redacted]") {
			t.Fatalf("%s: %v %s", st, isErr, text)
		}
		var out map[string]any
		_ = json.Unmarshal([]byte(text), &out)
		var schema, example map[string]any
		if err := json.Unmarshal([]byte(out["schema"].(string)), &schema); err != nil || schema["type"] != "object" {
			t.Errorf("%s schema: %v", st, err)
		}
		if err := json.Unmarshal([]byte(out["example"].(string)), &example); err != nil || example["service_type"] != st || example[out["block_key"].(string)] == nil {
			t.Errorf("%s example: %v %v", st, err, example)
		}
		if len(out["service_types"].([]any)) != 12 || len(out["references"].([]any)) == 0 {
			t.Errorf("%s: %v", st, out)
		}
	}
	text, _ := callTool(t, h, "get_socket_config_schema", map[string]any{"socket_type": "ssh"})
	for _, want := range []string{"prompt_client", "use_connector_user", "border0_certificate", `\"from:\"`, `${from:...}`, "password"} {
		if !strings.Contains(text, want) {
			t.Errorf("ssh schema output lacks %q", want)
		}
	}
	for _, st := range []string{"vpn", "aws_access", "ftp"} {
		if _, isErr := callTool(t, h, "get_socket_config_schema", map[string]any{"socket_type": st}); !isErr {
			t.Errorf("%s accepted", st)
		}
	}
	if len(f.requests) != 0 {
		t.Errorf("schema tool called the API: %v", f.requests)
	}
}

func TestCreateSocketBodiesAllTypes(t *testing.T) {
	cases := []struct {
		name, socketType, cfg, wantExtra, wantCfg string
	}{
		{"ssh", "ssh",
			`{"service_type":"ssh","ssh_service_configuration":{"ssh_service_type":"standard","standard_ssh_service_configuration":{"hostname":"10.0.0.10","port":22,"ssh_authentication_type":"private_key","private_key_auth_configuration":{"username":"root","private_key":"from:aws:ssm:/k"}}}}`,
			`"upstream_type":"ssh"`,
			`{"service_type":"ssh","ssh_service_configuration":{"ssh_service_type":"standard","standard_ssh_service_configuration":{"hostname":"10.0.0.10","port":22,"ssh_authentication_type":"private_key","private_key_auth_configuration":{"username":"root","private_key":"from:aws:ssm:/k"}}}}`},
		{"http", "http",
			`{"http_service_configuration":{"http_service_type":"standard","standard_http_service_configuration":{"hostname":"10.0.0.20","port":8080,"scheme":"http","host_header":"app.internal"}}}`,
			`"upstream_type":"http","upstream_http_hostname":"app.internal"`,
			`{"service_type":"http","http_service_configuration":{"http_service_type":"standard","standard_http_service_configuration":{"hostname":"10.0.0.20","port":8080,"scheme":"http","host_header":"app.internal"}}}`},
		{"http-files", "http",
			`{"http_service_configuration":{"http_service_type":"connector_file_server","fileserver_http_service_configuration":{"top_level_directory":"/srv"}}}`,
			`"upstream_type":"http"`,
			`{"service_type":"http","http_service_configuration":{"http_service_type":"connector_file_server","fileserver_http_service_configuration":{"top_level_directory":"/srv"}}}`},
		{"database", "database",
			`{"database_service_configuration":{"database_service_type":"standard","standard_database_service_configuration":{"hostname":"10.0.0.30","port":5432,"protocol":"postgres","authentication_type":"username_and_password","username_and_password_auth_configuration":{"username":"app","password":"pw-1"}}}}`,
			`"upstream_type":"postgres"`,
			`{"service_type":"database","database_service_configuration":{"database_service_type":"standard","standard_database_service_configuration":{"hostname":"10.0.0.30","port":5432,"protocol":"postgres","authentication_type":"username_and_password","username_and_password_auth_configuration":{"username":"app","password":"pw-1"}}}}`},
		{"database-noproto", "database",
			`{"database_service_configuration":{"database_service_type":"gcp_cloudsql","gcp_cloudsql_database_service_configuration":{"cloudsql_connector_iam_configuration":{"username":"u","instance_id":"p:r:i"}}}}`,
			`"upstream_type":"mysql"`,
			`{"service_type":"database","database_service_configuration":{"database_service_type":"gcp_cloudsql","gcp_cloudsql_database_service_configuration":{"hostname":"","port":0,"protocol":"","cloudsql_connector_iam_configuration":{"username":"u","instance_id":"p:r:i","gcp_credentials_json":""}}}}`},
		{"tls", "tls",
			`{"tls_service_configuration":{"tls_service_type":"standard","standard_tls_service_configuration":{"hostname":"10.0.0.40","port":443}}}`,
			`"upstream_type":"tls"`,
			`{"service_type":"tls","tls_service_configuration":{"tls_service_type":"standard","standard_tls_service_configuration":{"hostname":"10.0.0.40","port":443}}}`},
		{"vnc", "vnc",
			`{"vnc_service_configuration":{"hostname":"10.0.0.50","port":5900,"password":"pw-2"}}`,
			`"upstream_type":"vnc"`,
			`{"service_type":"vnc","vnc_service_configuration":{"hostname":"10.0.0.50","port":5900,"password":"pw-2"}}`},
		{"rdp", "rdp",
			`{"rdp_service_configuration":{"hostname":"10.0.0.60","port":3389,"username":"admin","password":"pw-3","domain":"corp"}}`,
			`"upstream_type":"rdp"`,
			`{"service_type":"rdp","rdp_service_configuration":{"hostname":"10.0.0.60","port":3389,"username":"admin","password":"pw-3","domain":"corp"}}`},
		{"subnet_router", "subnet_router",
			`{"subnet_router_service_configuration":{"ipv4_cidr_ranges":["10.0.0.0/24"],"ipv6_cidr_ranges":[],"dns_patterns":["*.corp.example.com"]}}`,
			``,
			`{"service_type":"subnet_router","subnet_router_service_configuration":{"ipv4_cidr_ranges":["10.0.0.0/24"],"ipv6_cidr_ranges":[],"dns_patterns":["*.corp.example.com"]}}`},
		{"exit_node", "exit_node",
			`{"exit_node_service_configuration":{}}`,
			``,
			`{"service_type":"exit_node","exit_node_service_configuration":{}}`},
		{"snowflake", "snowflake",
			`{"snowflake_service_configuration":{"account":"org-acct","username":"svc","password":"pw-4"}}`,
			``,
			`{"service_type":"snowflake","snowflake_service_configuration":{"account":"org-acct","username":"svc","password":"pw-4"}}`},
		{"elasticsearch", "elasticsearch",
			`{"elasticsearch_service_configuration":{"elasticsearch_service_type":"standard","standard_elasticsearch_service_configuration":{"hostname":"10.0.0.70","port":9200,"protocol":"https","authentication_type":"basic","basic_auth_configuration":{"username":"elastic","password":"pw-5"}}}}`,
			``,
			`{"service_type":"elasticsearch","elasticsearch_service_configuration":{"elasticsearch_service_type":"standard","standard_elasticsearch_service_configuration":{"hostname":"10.0.0.70","port":9200,"protocol":"https","authentication_type":"basic","basic_auth_configuration":{"username":"elastic","password":"pw-5"}}}}`},
		{"kubernetes", "kubernetes",
			`{"kubernetes_service_configuration":{"kubernetes_service_type":"aws_eks","aws_eks_kubernetes_service_configuration":{"eks_cluster_name":"prod","eks_cluster_region":"us-east-1","aws_credentials":{"aws_access_key_id":"${from:aws:ssm:/id}","aws_secret_access_key":"${from:aws:ssm:/key}"}}}}`,
			``,
			`{"service_type":"kubernetes","kubernetes_service_configuration":{"kubernetes_service_type":"aws_eks","aws_eks_kubernetes_service_configuration":{"eks_cluster_name":"prod","eks_cluster_region":"us-east-1","aws_credentials":{"aws_access_key_id":"${from:aws:ssm:/id}","aws_secret_access_key":"${from:aws:ssm:/key}"}}}}`},
		{"aws_s3", "aws_s3",
			`{"aws_s3_service_configuration":{"bucket_allowlist":["logs-*"],"aws_credentials":{"aws_profile":"prod"}}}`,
			``,
			`{"service_type":"aws_s3","aws_s3_service_configuration":{"bucket_allowlist":["logs-*"],"aws_credentials":{"aws_profile":"prod"}}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			name := strings.ReplaceAll(tc.name, "_", "-")
			h, f := socketSetup(t, map[string]fakeResponse{"POST /socket": {body: `{"socket_id":"` + socketID + `","name":"` + name +
				`","socket_type":"` + tc.socketType + `","upstream_password":"leak","tags":{"team":"x"},"connectors":[{"connector_id":"` + connID + `","name":"c"}]}`}})
			var cfg map[string]any
			if err := json.Unmarshal([]byte(tc.cfg), &cfg); err != nil {
				t.Fatal(err)
			}
			text, isErr := callTool(t, h, "create_socket", map[string]any{
				"name": name, "socket_type": tc.socketType, "display_name": "D", "description": "desc", "recording_enabled": true,
				"tags": map[string]any{"team": "x"}, "connector_ids": []any{connID}, "upstream_configuration": cfg,
			})
			if isErr {
				t.Fatal(text)
			}
			if strings.Contains(text, "leak") || strings.Contains(text, "pw-") || !strings.Contains(text, "svc:"+name) {
				t.Errorf("result = %s", text)
			}
			if f.last() != "POST /socket?" || len(f.requests) != 1 {
				t.Fatalf("requests = %v", f.requests)
			}
			extra := ""
			if tc.wantExtra != "" {
				extra = tc.wantExtra + ","
			}
			jsonEqual(t, f.bodies[0], `{"name":"`+name+`","socket_type":"`+tc.socketType+`","display_name":"D","description":"desc",`+extra+
				`"recording_enabled":true,"tags":{"team":"x"},"connector_ids":["`+connID+`"],"upstream_configuration":`+tc.wantCfg+`}`)
		})
	}
}

func TestCreateSocketWithoutUpstream(t *testing.T) {
	h, f := socketSetup(t, map[string]fakeResponse{"POST /socket": {body: `{"socket_id":"` + socketID + `"}`}})
	callJSON(t, h, "create_socket", map[string]any{"name": "db", "socket_type": "database"})
	jsonEqual(t, f.bodies[0], `{"name":"db","socket_type":"database","upstream_type":"mysql","recording_enabled":false}`)
	callJSON(t, h, "create_socket", map[string]any{"name": "sr", "socket_type": "subnet_router"})
	jsonEqual(t, f.bodies[1], `{"name":"sr","socket_type":"subnet_router","recording_enabled":false}`)
}

func TestCreateSocketRefusalsMakeNoRequest(t *testing.T) {
	h, f := socketSetup(t, nil)
	vnc := map[string]any{"vnc_service_configuration": map[string]any{"hostname": "h", "port": 5900}}
	for name, tc := range map[string]struct {
		args map[string]any
		want string
	}{
		"bad name":          {map[string]any{"name": "Bad_Name", "socket_type": "vnc"}, "DNS label"},
		"protected name":    {map[string]any{"name": "border0-mcp", "socket_type": "vnc"}, "protected"},
		"vpn":               {map[string]any{"name": "a", "socket_type": "vpn"}, "socket_type must be one of"},
		"aws_access":        {map[string]any{"name": "a", "socket_type": "aws_access"}, "socket_type must be one of"},
		"connectors only":   {map[string]any{"name": "a", "socket_type": "vnc", "connector_ids": []any{connID}}, "together"},
		"config only":       {map[string]any{"name": "a", "socket_type": "vnc", "upstream_configuration": vnc}, "together"},
		"bad connector":     {map[string]any{"name": "a", "socket_type": "vnc", "connector_ids": []any{"x"}, "upstream_configuration": vnc}, "UUID"},
		"reserved tag":      {map[string]any{"name": "a", "socket_type": "vnc", "tags": map[string]any{"managed_by": "border0-mcp"}}, "reserved"},
		"long description":  {map[string]any{"name": "a", "socket_type": "vnc", "description": strings.Repeat("x", 201)}, "200"},
		"unknown field":     {map[string]any{"name": "a", "socket_type": "vnc", "connector_ids": []any{connID}, "upstream_configuration": map[string]any{"vnc_service_configuration": map[string]any{"hostname": "h", "port": 1, "pasword": "sekrit-9"}}}, `unknown field "pasword"`},
		"wrong type":        {map[string]any{"name": "a", "socket_type": "vnc", "connector_ids": []any{connID}, "upstream_configuration": map[string]any{"vnc_service_configuration": map[string]any{"hostname": "h", "port": "sekrit-9"}}}, "port must be an integer"},
		"other block":       {map[string]any{"name": "a", "socket_type": "vnc", "connector_ids": []any{connID}, "upstream_configuration": map[string]any{"rdp_service_configuration": map[string]any{}}}, "rdp_service_configuration block"},
		"service mismatch":  {map[string]any{"name": "a", "socket_type": "vnc", "connector_ids": []any{connID}, "upstream_configuration": map[string]any{"service_type": "rdp", "vnc_service_configuration": map[string]any{}}}, "service_type must be"},
		"nil sub-block":     {map[string]any{"name": "a", "socket_type": "database", "connector_ids": []any{connID}, "upstream_configuration": map[string]any{"database_service_configuration": map[string]any{"database_service_type": "standard"}}}, "standard database service configuration is required"},
		"null sub-block":    {map[string]any{"name": "a", "socket_type": "ssh", "connector_ids": []any{connID}, "upstream_configuration": map[string]any{"ssh_service_configuration": map[string]any{"ssh_service_type": "standard", "standard_ssh_service_configuration": nil}}}, "must have standard ssh service configuration"},
		"null block":        {map[string]any{"name": "a", "socket_type": "exit_node", "connector_ids": []any{connID}, "upstream_configuration": map[string]any{"exit_node_service_configuration": nil}}, "must have exit_node service configuration"},
		"sdk validation":    {map[string]any{"name": "a", "socket_type": "vnc", "connector_ids": []any{connID}, "upstream_configuration": map[string]any{"vnc_service_configuration": map[string]any{"hostname": "h", "port": 1, "password": "sekrit-9-long"}}}, "at most 8"},
		"redacted copy":     {map[string]any{"name": "a", "socket_type": "vnc", "connector_ids": []any{connID}, "upstream_configuration": map[string]any{"vnc_service_configuration": map[string]any{"hostname": "h", "port": 1, "password": "[redacted]"}}}, "placeholder"},
		"header value leak": {map[string]any{"name": "a", "socket_type": "http", "connector_ids": []any{connID}, "upstream_configuration": map[string]any{"http_service_configuration": map[string]any{"http_service_type": "standard", "standard_http_service_configuration": map[string]any{"hostname": "h", "port": 80, "scheme": "http", "host_header": "h", "headers": []any{map[string]any{"key": "X-Auth", "value": "sekrit-9\x01"}}}}}}, "invalid character"},
	} {
		text, isErr := callTool(t, h, "create_socket", tc.args)
		if !isErr || !strings.Contains(text, tc.want) || strings.Contains(text, "sekrit") {
			t.Errorf("%s: isErr=%v text=%q want %q", name, isErr, text, tc.want)
		}
	}
	if len(f.requests) != 0 {
		t.Errorf("API called: %v", f.requests)
	}
}

func TestCreateSocketAPIErrorIsScrubbed(t *testing.T) {
	h, _ := socketSetup(t, map[string]fakeResponse{"POST /socket": {status: 400, body: `{"error_message":"bad password skt-77ab"}`}})
	text, isErr := callTool(t, h, "create_socket", map[string]any{"name": "a", "socket_type": "vnc", "connector_ids": []any{connID},
		"upstream_configuration": map[string]any{"vnc_service_configuration": map[string]any{"hostname": "h", "port": 1, "password": "skt-77ab"}}})
	if !isErr || strings.Contains(text, "skt-77ab") || !strings.Contains(text, "HTTP 400") {
		t.Errorf("%v %q", isErr, text)
	}
}

// --- update ---

const storedSocket = `{"socket_id":"` + socketID + `","name":"web","socket_type":"http","display_name":"Web","description":"old",` +
	`"tags":{"team":"a"},"custom_domains":["web.example.com"],"cloud_authentication_email_allowed_addressses":["a@x.com"],` +
	`"cloud_authentication_email_allowed_domains":["x.com"],"upstream_username":"legacy-user","upstream_password":"legacy-pw-secret",` +
	`"recording_enabled":true,"upstream_type":"http","upstream_http_hostname":"app","connector_managed":false,` +
	`"connectors":[{"connector_id":"` + connID + `","name":"c1"}]}`

const storedConfig = `{"service_type":"http","http_service_configuration":{"http_service_type":"standard","standard_http_service_configuration":` +
	`{"hostname":"10.0.0.1","port":80,"scheme":"http","host_header":"app","headers":[{"key":"Authorization","value":"Bearer stored-secret"}]}},"future_field":7}`

// preserved is the part of every PUT body that carries the stored values.
const preserved = `"custom_domains":["web.example.com"],"cloud_authentication_email_allowed_addressses":["a@x.com"],` +
	`"cloud_authentication_email_allowed_domains":["x.com"],` + legacyCredentials

const legacyCredentials = `"upstream_username":"legacy-user","upstream_password":"legacy-pw-secret"`

func updateRoutes(socket string) map[string]fakeResponse {
	return map[string]fakeResponse{
		"GET /socket/web":                                      {body: socket},
		"GET /socket/" + socketID:                              {body: socket},
		"PUT /socket/" + socketID:                              {body: socket},
		"GET /socket/" + socketID + "/upstream_configurations": {body: `{"list":[{"config":` + storedConfig + `}]}`},
	}
}

func TestUpdateSocketPreservesEveryField(t *testing.T) {
	h, f := socketSetup(t, updateRoutes(storedSocket))
	text, isErr := callTool(t, h, "update_socket", map[string]any{"socket_id_or_name": "web", "description": "new"})
	if isErr {
		t.Fatal(text)
	}
	if strings.Contains(text, "legacy-pw-secret") || strings.Contains(text, "stored-secret") {
		t.Errorf("leak: %s", text)
	}
	want := []string{"GET /socket/web?", "PUT /socket/" + socketID + "?", "GET /socket/" + socketID + "?"}
	if !reflect.DeepEqual(f.requests, want) {
		t.Fatalf("requests = %v", f.requests)
	}
	jsonEqual(t, f.bodies[1], `{"name":"web","socket_type":"http","display_name":"Web","description":"new","tags":{"team":"a"},`+preserved+`}`)

	// Tags {} clears, display_name "" clears, recording toggles.
	callJSON(t, h, "update_socket", map[string]any{"socket_id_or_name": "web", "tags": map[string]any{}, "display_name": "", "recording_enabled": false})
	jsonEqual(t, f.bodies[4], `{"name":"web","socket_type":"http","display_name":"","description":"old","tags":{},"recording_enabled":false,`+preserved+`}`)
}

func TestUpdateSocketConnectorOnlyResendsStoredConfig(t *testing.T) {
	h, f := socketSetup(t, updateRoutes(storedSocket))
	text, isErr := callTool(t, h, "update_socket", map[string]any{"socket_id_or_name": "web", "connector_ids": []any{conn2}})
	if isErr {
		t.Fatal(text)
	}
	if strings.Contains(text, "stored-secret") || strings.Contains(text, "legacy-pw") || strings.Contains(text, "10.0.0.1") || strings.Contains(text, "future_field") {
		t.Errorf("stored config leaked: %s", text)
	}
	if f.requests[1] != "GET /socket/"+socketID+"/upstream_configurations?" || f.requests[2] != "PUT /socket/"+socketID+"?" {
		t.Fatalf("requests = %v", f.requests)
	}
	jsonEqual(t, f.bodies[2], `{"name":"web","socket_type":"http","display_name":"Web","description":"old","tags":{"team":"a"},`+preserved+
		`,"connector_ids":["`+conn2+`"],"upstream_configuration":`+storedConfig+`}`)
}

func TestUpdateSocketConnectorOnlyAbortsWhenConfigUnreadable(t *testing.T) {
	for name, resp := range map[string]fakeResponse{
		"404":   {status: 404, body: `{"error_message":"not found stored-secret"}`},
		"403":   {status: 403, body: `{"error_message":"forbidden stored-secret"}`},
		"empty": {body: `{"list":[]}`},
		"two":   {body: `{"list":[{"config":` + storedConfig + `},{"config":` + storedConfig + `}]}`},
	} {
		routes := updateRoutes(storedSocket)
		routes["GET /socket/"+socketID+"/upstream_configurations"] = resp
		h, f := socketSetup(t, routes)
		text, isErr := callTool(t, h, "update_socket", map[string]any{"socket_id_or_name": "web", "connector_ids": []any{conn2}})
		if !isErr || strings.Contains(text, "stored-secret") || !strings.Contains(text, "Nothing was changed") && !strings.Contains(text, "nothing was changed") {
			t.Errorf("%s: %v %q", name, isErr, text)
		}
		if w := writes(f); len(w) != 0 {
			t.Errorf("%s: wrote %v", name, w)
		}
	}
}

func TestUpdateSocketUpstreamIsFullReplacement(t *testing.T) {
	h, f := socketSetup(t, updateRoutes(storedSocket))
	text, isErr := callTool(t, h, "update_socket", map[string]any{"socket_id_or_name": "web", "upstream_configuration": map[string]any{
		"http_service_configuration": map[string]any{"http_service_type": "standard", "standard_http_service_configuration": map[string]any{
			"hostname": "10.0.0.2", "port": 8080, "scheme": "https", "host_header": "new.internal"}}}})
	if isErr {
		t.Fatal(text)
	}
	if len(f.requests) != 3 || strings.Contains(f.bodies[1], "stored-secret") {
		t.Fatalf("requests = %v body = %s", f.requests, f.bodies[1])
	}
	// Stored credentials, legacy fields included, never travel with a new upstream.
	if !strings.Contains(text, "legacy fields were cleared") || strings.Contains(text, "legacy-pw") {
		t.Errorf("result = %s", text)
	}
	jsonEqual(t, f.bodies[1], `{"name":"web","socket_type":"http","display_name":"Web","description":"old","tags":{"team":"a"},`+
		strings.TrimSuffix(preserved, ","+legacyCredentials)+
		`,"upstream_type":"http","upstream_http_hostname":"new.internal","connector_ids":["`+connID+`"],"upstream_configuration":`+
		`{"service_type":"http","http_service_configuration":{"http_service_type":"standard","standard_http_service_configuration":{"hostname":"10.0.0.2","port":8080,"scheme":"https","host_header":"new.internal"}}}}`)
}

func TestUpdateSocketRename(t *testing.T) {
	h, f := socketSetup(t, updateRoutes(storedSocket))
	out := callJSON(t, h, "update_socket", map[string]any{"socket_id_or_name": "web", "name": "web2"})
	if !strings.Contains(out["warning"].(string), "svc:web2") || !strings.Contains(out["warning"].(string), "URLs") {
		t.Errorf("out = %v", out)
	}
	jsonEqual(t, f.bodies[2], `{"name":"web2","socket_type":"http","display_name":"Web","description":"old","tags":{"team":"a"},`+preserved+
		`,"connector_ids":["`+connID+`"],"upstream_configuration":`+storedConfig+`}`)
}

func TestUpdateSocketRefusalsMakeNoWrite(t *testing.T) {
	managed := strings.Replace(storedSocket, `"connector_managed":false`, `"connector_managed":true`, 1)
	protected := strings.Replace(storedSocket, `"name":"web"`, `"name":"border0-mcp"`, 1)
	vpn := strings.Replace(storedSocket, `"socket_type":"http"`, `"socket_type":"vpn"`, 1)
	for name, tc := range map[string]struct {
		socket string
		args   map[string]any
		want   string
	}{
		"nothing":            {storedSocket, map[string]any{}, "nothing to change"},
		"same values":        {storedSocket, map[string]any{"description": "old", "tags": map[string]any{"team": "a"}, "recording_enabled": true, "connector_ids": []any{connID}, "name": "web"}, "nothing to change"},
		"empty description":  {storedSocket, map[string]any{"description": ""}, "cannot be cleared"},
		"type change":        {storedSocket, map[string]any{"socket_type": "ssh", "description": "x"}, "socket_type cannot change"},
		"rename protected":   {storedSocket, map[string]any{"name": "border0-mcp"}, "protected"},
		"rename bad":         {storedSocket, map[string]any{"name": "Web_2"}, "DNS label"},
		"protected socket":   {protected, map[string]any{"description": "x"}, "protected"},
		"reserved tag":       {storedSocket, map[string]any{"tags": map[string]any{"managed_by": "border0-mcp"}}, "reserved"},
		"vpn socket":         {vpn, map[string]any{"description": "x"}, "update_socket supports"},
		"managed connectors": {managed, map[string]any{"connector_ids": []any{conn2}}, "connector-managed"},
		"managed upstream": {managed, map[string]any{"upstream_configuration": map[string]any{"http_service_configuration": map[string]any{
			"http_service_type": "standard", "standard_http_service_configuration": map[string]any{"hostname": "h", "port": 80, "scheme": "http", "host_header": "h"}}}}, "connector-managed"},
		"bad config": {storedSocket, map[string]any{"upstream_configuration": map[string]any{"http_service_configuration": map[string]any{"http_service_type": "standard", "x": 1}}}, `unknown field "x"`},
	} {
		h, f := socketSetup(t, updateRoutes(tc.socket))
		tc.args["socket_id_or_name"] = "web"
		text, isErr := callTool(t, h, "update_socket", tc.args)
		if !isErr || !strings.Contains(text, tc.want) || strings.Contains(text, "legacy-pw") {
			t.Errorf("%s: %v %q, want %q", name, isErr, text, tc.want)
		}
		if w := writes(f); len(w) != 0 {
			t.Errorf("%s: wrote %v", name, w)
		}
	}
}

func TestUpdateManagedSocketBuiltInUpstream(t *testing.T) {
	managed := strings.Replace(strings.Replace(storedSocket, `"connector_managed":false`, `"connector_managed":true`, 1), `"socket_type":"http"`, `"socket_type":"ssh"`, 1)
	h, f := socketSetup(t, updateRoutes(managed))
	callJSON(t, h, "update_socket", map[string]any{"socket_id_or_name": "web", "upstream_configuration": map[string]any{
		"ssh_service_configuration": map[string]any{"ssh_service_type": "connector_built_in_ssh_service",
			"built_in_ssh_service_configuration": map[string]any{"username_provider": "use_connector_user"}}}})
	jsonEqual(t, f.bodies[1], `{"name":"web","socket_type":"ssh","display_name":"Web","description":"old","tags":{"team":"a"},`+strings.TrimSuffix(preserved, ","+legacyCredentials)+
		`,"upstream_type":"ssh","connector_ids":["`+connID+`"],"upstream_configuration":{"service_type":"ssh","ssh_service_configuration":`+
		`{"ssh_service_type":"connector_built_in_ssh_service","built_in_ssh_service_configuration":{"username_provider":"use_connector_user"}}}}`)
}

func TestUpdateSocketPutErrorScrubsStoredSecrets(t *testing.T) {
	routes := updateRoutes(storedSocket)
	routes["PUT /socket/"+socketID] = fakeResponse{status: 400, body: `{"error_message":"bad header Bearer stored-secret / legacy-pw-secret"}`}
	h, _ := socketSetup(t, routes)
	text, isErr := callTool(t, h, "update_socket", map[string]any{"socket_id_or_name": "web", "connector_ids": []any{conn2}})
	if !isErr || strings.Contains(text, "stored-secret") || strings.Contains(text, "legacy-pw-secret") {
		t.Errorf("%v %q", isErr, text)
	}
}

// --- delete ---

func TestDeleteSocket(t *testing.T) {
	routes := map[string]fakeResponse{
		"GET /socket/web":            {body: `{"socket_id":"` + socketID + `","name":"web"}`},
		"GET /socket/border0-mcp":    {body: `{"socket_id":"` + socketID + `","name":"border0-mcp"}`},
		"GET /socket/builtin":        {body: `{"socket_id":"` + socketID + `","name":"builtin","connector_managed":true}`},
		"GET /socket/noid":           {body: `{"socket_id":"../x","name":"noid"}`},
		"DELETE /socket/" + socketID: {status: 204},
	}
	h, f := socketSetup(t, routes)
	for name, tc := range map[string]struct {
		args map[string]any
		want string
	}{
		"protected":  {map[string]any{"socket_id_or_name": "border0-mcp", "confirm_name": "border0-mcp"}, "protected"},
		"no confirm": {map[string]any{"socket_id_or_name": "web"}, "confirm_name"},
		"mismatch":   {map[string]any{"socket_id_or_name": "web", "confirm_name": "Web"}, "confirm_name"},
		"managed":    {map[string]any{"socket_id_or_name": "builtin", "confirm_name": "builtin"}, "update_connector"},
		"bad id":     {map[string]any{"socket_id_or_name": "noid", "confirm_name": "noid"}, "unexpected socket id"},
	} {
		text, isErr := callTool(t, h, "delete_socket", tc.args)
		if !isErr || !strings.Contains(text, tc.want) {
			t.Errorf("%s: %v %q", name, isErr, text)
		}
	}
	if w := writes(f); len(w) != 0 {
		t.Fatalf("wrote %v", w)
	}
	out := callJSON(t, h, "delete_socket", map[string]any{"socket_id_or_name": "web", "confirm_name": "web"})
	expect(t, out["deleted"], true, out["socket_id"], socketID, out["name"], "web")
	if f.last() != "DELETE /socket/"+socketID+"?" {
		t.Errorf("last = %q", f.last())
	}
}

// The API refuses an update of a connector-managed socket that omits its connectors.
func TestUpdateManagedSocketRepeatsConnectors(t *testing.T) {
	managed := strings.Replace(storedSocket, `"connector_managed":false`, `"connector_managed":true`, 1)
	h, f := socketSetup(t, updateRoutes(managed))
	callJSON(t, h, "update_socket", map[string]any{"socket_id_or_name": "web", "description": "new"})
	jsonEqual(t, f.bodies[1], `{"name":"web","socket_type":"http","display_name":"Web","description":"new","tags":{"team":"a"},`+preserved+
		`,"connector_ids":["`+connID+`"]}`)
}

func TestUpdateSocketRenameWithoutStoredConfig(t *testing.T) {
	routes := updateRoutes(storedSocket)
	routes["GET /socket/"+socketID+"/upstream_configurations"] = fakeResponse{status: 404, body: `{}`}
	h, f := socketSetup(t, routes)
	callJSON(t, h, "update_socket", map[string]any{"socket_id_or_name": "web", "name": "web2"})
	jsonEqual(t, f.bodies[2], `{"name":"web2","socket_type":"http","display_name":"Web","description":"old","tags":{"team":"a"},`+preserved+`}`)
}

// The API answers some unsupported requests with a bare 500; the tools say what it means.
func TestServerErrorHints(t *testing.T) {
	boom := fakeResponse{status: 500, body: `{"error_message":"something went wrong"}`}
	snowflake := map[string]any{"name": "sf", "socket_type": "snowflake", "connector_ids": []any{connID}, "upstream_configuration": map[string]any{
		"snowflake_service_configuration": map[string]any{"account": "org-acct", "username": "u", "password": "pw-secret"}}}
	const hint = "likely cause"
	for name, tc := range map[string]struct {
		tool   string
		args   map[string]any
		status fakeResponse
		want   string
	}{
		"snowflake":            {"create_socket", snowflake, boom, "cannot create snowflake"},
		"snowflake other code": {"create_socket", snowflake, fakeResponse{status: 400, body: `{"error_message":"bad"}`}, ""},
		"socket rename":        {"update_socket", map[string]any{"socket_id_or_name": "web", "name": "web2"}, boom, "Tailscale service"},
		"socket description":   {"update_socket", map[string]any{"socket_id_or_name": "web", "description": "x"}, boom, ""},
		"connector rename":     {"update_connector", map[string]any{"connector_id": connID, "name": "c2"}, boom, "service account"},
		"connector text":       {"update_connector", map[string]any{"connector_id": connID, "description": "x"}, boom, ""},
	} {
		routes := updateRoutes(storedSocket)
		routes["GET "+connPath] = fakeResponse{body: connectorJSON("c1", "", "")}
		for _, r := range []string{"POST /socket", "PUT /socket/" + socketID, "PUT /connector"} {
			routes[r] = tc.status
		}
		h, _ := socketSetup(t, routes)
		text, isErr := callTool(t, h, tc.tool, tc.args)
		if !strings.Contains(text, fmt.Sprintf("HTTP %d: ", tc.status.status)) {
			t.Errorf("%s: %q is not the API's error", name, text)
		}
		if !isErr || strings.Contains(text, hint) != (tc.want != "") || !strings.Contains(text, tc.want) || strings.Contains(text, "pw-secret") {
			t.Errorf("%s: isErr=%v %q, want hint %q", name, isErr, text, tc.want)
		}
	}
}
