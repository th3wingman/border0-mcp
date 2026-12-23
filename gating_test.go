package main

import (
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/th3wingman/border0-mcp/internal/tools"
)

var (
	readTools = []string{"list_sockets", "get_socket", "list_connectors", "list_sessions", "get_session", "get_session_recording",
		"session_stats", "list_audit_actions", "get_connector", "list_connector_tokens", "list_service_accounts",
		"get_service_account", "list_service_account_tokens"}
	writeTools = []string{"create_connector_invite", "get_connector_invite_status", "create_sandbox_socket", "delete_sandbox_socket",
		"kill_session", "get_socket_config_schema", "create_socket", "update_socket", "create_connector", "update_connector"}
	deleteTools = []string{"delete_socket", "delete_connector"}
	iamTools    = []string{"create_connector_token", "delete_connector_token", "create_service_account", "update_service_account",
		"delete_service_account", "create_service_account_token", "delete_service_account_token"}
)

// TestSwitchesGateTools checks the exact tool set of every switch and that annotations match what a tool does.
func TestSwitchesGateTools(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  tools.Config
		want [][]string
	}{
		{"none", tools.Config{}, nil},
		{"writes", tools.Config{EnableWrites: true}, [][]string{writeTools}},
		{"deletes", tools.Config{EnableDeletes: true}, [][]string{deleteTools}},
		{"iam", tools.Config{EnableIAM: true}, [][]string{iamTools}},
		{"all", tools.Config{EnableWrites: true, EnableDeletes: true, EnableIAM: true}, [][]string{writeTools, deleteTools, iamTools}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := setupWith(t, nil, tc.cfg)
			want := append([]string{}, readTools...)
			for _, w := range tc.want {
				want = append(want, w...)
			}
			var got []string
			for _, tl := range rpc(t, h, "tools/list", map[string]any{})["tools"].([]any) {
				m := tl.(map[string]any)
				name := m["name"].(string)
				got = append(got, name)
				ann, _ := m["annotations"].(map[string]any)
				readOnly := !strings.HasPrefix(name, "create_") && !strings.HasPrefix(name, "update_") &&
					!strings.HasPrefix(name, "delete_") && name != "kill_session"
				if (ann["readOnlyHint"] == true) != readOnly {
					t.Errorf("%s: readOnlyHint = %v", name, ann["readOnlyHint"])
				}
				if !readOnly && ann["destructiveHint"] != !strings.HasPrefix(name, "create_") {
					t.Errorf("%s: destructiveHint = %v", name, ann["destructiveHint"])
				}
				if m["title"] == "" || m["description"] == "" {
					t.Errorf("%s: missing title or description", name)
				}
			}
			sort.Strings(want)
			sort.Strings(got)
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("tools\n got %v\nwant %v", got, want)
			}
		})
	}
}

// Descriptions must not point to a tool the server does not offer.
func TestDescriptionsNameOnlyRegisteredTools(t *testing.T) {
	all := append(append(append(append([]string{}, readTools...), writeTools...), deleteTools...), iamTools...)
	for _, cfg := range []tools.Config{{}, {EnableWrites: true}, {EnableDeletes: true}, {EnableIAM: true}} {
		h, _ := setupWith(t, nil, cfg)
		desc := map[string]string{}
		for _, tl := range rpc(t, h, "tools/list", map[string]any{})["tools"].([]any) {
			m := tl.(map[string]any)
			desc[m["name"].(string)] = m["description"].(string)
		}
		for name, d := range desc {
			words := strings.FieldsFunc(d, func(r rune) bool { return r != '_' && (r < 'a' || r > 'z') })
			for _, other := range all {
				if _, ok := desc[other]; !ok && slices.Contains(words, other) {
					t.Errorf("%+v: %s mentions %s, which is not registered", cfg, name, other)
				}
			}
		}
	}
}
