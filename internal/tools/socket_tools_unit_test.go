package tools

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/borderzero/border0-go/types/service"
)

func TestSocketBlocksCoverExactlyTheTerraformTypes(t *testing.T) {
	if len(socketBlocks) != len(socketTypes) {
		t.Fatalf("socketBlocks has %d entries, socketTypes %d", len(socketBlocks), len(socketTypes))
	}
	for _, st := range []string{"vpn", "aws_access", "subnet_routes", ""} {
		if _, ok := socketBlocks[st]; ok {
			t.Errorf("%q must not be supported", st)
		}
	}
	for _, st := range socketTypes {
		b, ok := socketBlocks[st]
		if !ok {
			t.Fatalf("missing block for %s", st)
		}
		if !configBlockKeys[b.key] {
			t.Errorf("%s: %s is not a service.Configuration key", st, b.key)
		}
	}
}

func TestExamplesAreValidAndSchemasBuild(t *testing.T) {
	for _, st := range socketTypes {
		b := socketBlocks[st]
		ex, err := exampleJSON(st, b)
		if err != nil {
			t.Fatal(err)
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(ex), &raw); err != nil {
			t.Fatalf("%s example: %v", st, err)
		}
		if _, err := decodeUpstream(st, raw); err != nil {
			t.Errorf("%s example rejected: %v", st, err)
		}
		s, err := blockSchemaJSON(b)
		if err != nil {
			t.Fatalf("%s schema: %v", st, err)
		}
		var schema map[string]any
		if err := json.Unmarshal([]byte(s), &schema); err != nil || schema["type"] != "object" {
			t.Errorf("%s schema = %s (%v)", st, s, err)
		}
	}
}

func TestSchemaFlattensEmbeddedStructs(t *testing.T) {
	s, err := blockSchemaJSON(socketBlocks["rdp"])
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties           map[string]any `json:"properties"`
		AdditionalProperties any            `json:"additionalProperties"`
	}
	_ = json.Unmarshal([]byte(s), &schema)
	for _, k := range []string{"hostname", "port", "username", "password", "domain"} {
		if schema.Properties[k] == nil {
			t.Errorf("rdp schema lacks %s: %s", k, s)
		}
	}
	if schema.AdditionalProperties != false {
		t.Errorf("additionalProperties = %v", schema.AdditionalProperties)
	}
}

func TestSafeValidateRecoversPanics(t *testing.T) {
	var nilCfg *service.SshServiceConfiguration
	err := safeValidate(func() error { return nilCfg.Validate() })
	if err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Errorf("err = %v", err)
	}
	if err := safeValidate(func() error { return nil }); err != nil {
		t.Errorf("err = %v", err)
	}
}

func TestDecodeUpstreamErrorsNeverEchoValues(t *testing.T) {
	cases := map[string]struct {
		raw  string
		want string
	}{
		"unknown nested": {`{"vnc_service_configuration":{"hostname":"h","port":1,"passwrd":"sekrit-1"}}`, `unknown field "passwrd"`},
		"unknown top":    {`{"vnc_service_configuration":{"hostname":"h","port":1},"extra":"sekrit-1"}`, `unknown field "extra"`},
		"wrong type":     {`{"vnc_service_configuration":{"hostname":"h","port":"sekrit-1"}}`, "port must be an integer"},
		"overflow":       {`{"vnc_service_configuration":{"hostname":"h","port":7000000}}`, "port must be an integer"},
		"other block":    {`{"ssh_service_configuration":{"ssh_service_type":"sekrit-1"}}`, "ssh_service_configuration block"},
		"mismatch":       {`{"service_type":"ssh","vnc_service_configuration":{"hostname":"h","port":1}}`, `must be "vnc"`},
		"missing":        {`{"service_type":"vnc"}`, "needs a vnc_service_configuration"},
		"null block":     {`{"vnc_service_configuration":null}`, "must have vnc service configuration"},
		"placeholder":    {`{"vnc_service_configuration":{"hostname":"h","port":1,"password":"[redacted]"}}`, "placeholder"},
		"validate":       {`{"vnc_service_configuration":{"hostname":"h","port":1,"password":"sekrit-1-too-long"}}`, "at most 8"},
	}
	for name, tc := range cases {
		var raw map[string]any
		if err := json.Unmarshal([]byte(tc.raw), &raw); err != nil {
			t.Fatal(err)
		}
		_, err := decodeUpstream("vnc", raw)
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "sekrit") {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestValidateErrorIsScrubbed(t *testing.T) {
	// The SDK echoes header values in its error; header values are secrets.
	raw := map[string]any{"http_service_configuration": map[string]any{
		"http_service_type": "standard",
		"standard_http_service_configuration": map[string]any{
			"hostname": "h", "port": 80, "scheme": "http", "host_header": "h",
			"headers": []any{map[string]any{"key": "Authorization", "value": "Bearer sekrit\x01"}},
		},
	}}
	_, err := decodeUpstream("http", raw)
	if err == nil || strings.Contains(err.Error(), "sekrit") || !strings.Contains(err.Error(), "invalid character") {
		t.Errorf("err = %v", err)
	}
	if got := scrub("value ab failed", []string{"ab"}); strings.Contains(got, "ab ") {
		t.Errorf("short secret kept: %q", got)
	}
}

func TestUpstreamTypeAndHostname(t *testing.T) {
	cfg := &service.Configuration{DatabaseServiceConfiguration: &service.DatabaseServiceConfiguration{
		AwsRds: &service.AwsRdsDatabaseServiceConfiguration{DatabaseProtocol: "postgres"}}}
	for _, c := range []struct {
		st   string
		cfg  *service.Configuration
		want string
	}{
		{"ssh", nil, "ssh"}, {"http", nil, "http"}, {"tls", nil, "tls"}, {"vnc", nil, "vnc"}, {"rdp", nil, "rdp"},
		{"database", nil, "mysql"}, {"database", cfg, "postgres"},
		{"subnet_router", nil, ""}, {"exit_node", nil, ""}, {"snowflake", nil, ""}, {"elasticsearch", nil, ""},
		{"kubernetes", nil, ""}, {"aws_s3", nil, ""},
	} {
		if got := upstreamType(c.st, c.cfg); got != c.want {
			t.Errorf("upstreamType(%s) = %q, want %q", c.st, got, c.want)
		}
	}
	h := &service.Configuration{HttpServiceConfiguration: &service.HttpServiceConfiguration{
		StandardHttpServiceConfiguration: &service.StandardHttpServiceConfiguration{HostnameAndPort: service.HostnameAndPort{Hostname: "10.0.0.1"}}}}
	if got := httpHostname(h); got != "10.0.0.1" {
		t.Errorf("hostname fallback = %q", got)
	}
	h.HttpServiceConfiguration.StandardHttpServiceConfiguration.HostHeader = "app"
	if got := httpHostname(h); got != "app" {
		t.Errorf("host_header = %q", got)
	}
}

func TestScrubURLFragments(t *testing.T) {
	// url.Parse quotes only part of the password in this error.
	_, err := decodeUpstream("kubernetes", map[string]any{"kubernetes_service_configuration": map[string]any{
		"kubernetes_service_type":                   "standard",
		"standard_kubernetes_service_configuration": map[string]any{"server": "https://admin:hunter/two@k8s.internal"}}})
	if err == nil || strings.Contains(err.Error(), "hunter") || strings.Contains(err.Error(), "two@") {
		t.Errorf("err = %v", err)
	}
	if got := scrub(`bad "a\tbcd"`, []string{"a\tbcd"}); strings.Contains(got, "bcd") {
		t.Errorf("quoted secret left in %q", got)
	}
}
