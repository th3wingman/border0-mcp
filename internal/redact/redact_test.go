package redact

import (
	"reflect"
	"strings"
	"testing"
)

func TestValueRedactsSensitiveKeys(t *testing.T) {
	in := map[string]any{
		"upstream_password":  "hunter2",
		"protected_password": "x",
		"upstream_key":       "k",
		"sshkey":             "ssh-ed25519 AAAA",
		"SSHKey":             "mixed case",
		"api_key":            "a",
		"AccessKey":          "no underscore, not matched",
		"access_key_id":      "AKIA",
		"client_secret":      "s",
		"auth_token":         "t",
		"passphrase":         "p",
		"my_privateKey":      "pk",
		"credentials":        "c",
	}
	got := Value(in).(map[string]any)
	for k, v := range got {
		want := Placeholder
		if k == "AccessKey" {
			want = "no underscore, not matched"
		}
		if v != want {
			t.Errorf("%s = %v, want %v", k, v, want)
		}
	}
}

func TestValueNestedAndArrays(t *testing.T) {
	in := map[string]any{
		"list": []any{
			map[string]any{"config": map[string]any{
				"username_and_password_auth_configuration": map[string]any{
					"username": "u", "password": "p", "port": 5432.0, "empty": "",
				},
				"hostname": "db.internal",
			}},
			"plain",
		},
		"credentials": []any{"a", map[string]any{"x": "y", "n": nil, "b": true}},
	}
	want := map[string]any{
		"list": []any{
			map[string]any{"config": map[string]any{
				"username_and_password_auth_configuration": map[string]any{
					"username": Placeholder, "password": Placeholder, "port": 5432.0, "empty": "",
				},
				"hostname": "db.internal",
			}},
			"plain",
		},
		"credentials": []any{Placeholder, map[string]any{"x": Placeholder, "n": nil, "b": true}},
	}
	if got := Value(in); !reflect.DeepEqual(got, want) {
		t.Errorf("got %#v\nwant %#v", got, want)
	}
}

func TestValueLeavesEmptyAndNonStringsUnderSensitiveKeys(t *testing.T) {
	in := map[string]any{
		"upstream_password": "",
		"password_set":      false,
		"active_tokens":     3.0,
		"secret":            nil,
	}
	if got := Value(in); !reflect.DeepEqual(got, in) {
		t.Errorf("got %#v, want unchanged", got)
	}
}

func TestValueKeepsFalsePositives(t *testing.T) {
	in := map[string]any{
		"private_socket":    true,
		"upstream_username": "svc",
		"upstream_type":     "mysql",
		"socket_id":         "abc",
		"display_name":      "Passwords are fun", // value is not inspected
		"keys":              "k",
		"monkey":            "banana",
	}
	if got := Value(in); !reflect.DeepEqual(got, in) {
		t.Errorf("got %#v, want unchanged", got)
	}
}

func TestValuePrivateKeyContentAnyKey(t *testing.T) {
	pem := "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
	in := map[string]any{"note": pem, "list": []any{"x " + pem}, "fine": "-----BEGIN PUBLIC KEY-----"}
	got := Value(in).(map[string]any)
	if got["note"] != Placeholder || got["list"].([]any)[0] != Placeholder {
		t.Errorf("private key not redacted: %#v", got)
	}
	if got["fine"] != "-----BEGIN PUBLIC KEY-----" {
		t.Errorf("public key wrongly redacted")
	}
}

func TestValueOmitsLongCertificates(t *testing.T) {
	cert := "-----BEGIN CERTIFICATE-----\n" + strings.Repeat("A", 2000) + "\n-----END CERTIFICATE-----"
	short := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
	got := Value(map[string]any{"cert": cert, "short": short}).(map[string]any)
	if got["cert"] != "[omitted "+itoaForTest(len(cert))+" bytes]" {
		t.Errorf("cert = %v", got["cert"])
	}
	if got["short"] != short {
		t.Errorf("short cert changed")
	}
}

func TestValueDoesNotMutateInput(t *testing.T) {
	in := map[string]any{"password": "p", "a": []any{map[string]any{"token": "t"}}}
	Value(in)
	if in["password"] != "p" || in["a"].([]any)[0].(map[string]any)["token"] != "t" {
		t.Errorf("input mutated: %#v", in)
	}
}

func itoaForTest(n int) string {
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

func TestValueRedactsUpstreamConfigSecrets(t *testing.T) {
	in := map[string]any{
		"kubernetes": map[string]any{"client_key": "a", "client_key_data": "b", "token_file": "c", "server": "https://k8s"},
		"http": map[string]any{"headers": []any{
			map[string]any{"key": "Authorization", "value": "Bearer x"},
			map[string]any{"key": "X-Env", "values": []any{"y"}},
		}},
		"request":            map[string]any{"headers": map[string]any{"Authorization": "z", "Accept": "*/*"}},
		"tailscale_auth_key": map[string]any{"key": "tskey-x"},
	}
	want := map[string]any{
		"kubernetes": map[string]any{"client_key": Placeholder, "client_key_data": Placeholder, "token_file": Placeholder, "server": "https://k8s"},
		"http": map[string]any{"headers": []any{
			map[string]any{"key": "Authorization", "value": Placeholder},
			map[string]any{"key": "X-Env", "values": []any{Placeholder}},
		}},
		"request":            map[string]any{"headers": map[string]any{"Authorization": Placeholder, "Accept": "*/*"}},
		"tailscale_auth_key": map[string]any{"key": Placeholder},
	}
	if got := Value(in); !reflect.DeepEqual(got, want) {
		t.Errorf("got %#v\nwant %#v", got, want)
	}
}

func TestOneTimeSecretPassesThrough(t *testing.T) {
	got := Value(map[string]any{"token": OneTimeSecret("new"), "other_token": "old"}).(map[string]any)
	if got["token"] != OneTimeSecret("new") || got["other_token"] != Placeholder {
		t.Errorf("got %#v", got)
	}
}

func TestValueRedactsURLCredentials(t *testing.T) {
	for in, want := range map[string]string{
		"https://u:p@h:6443/x":             "https://[redacted]@h:6443/x",
		"//admin:pw@h":                     "//[redacted]@h",
		"https://admin:pw/part@h":          "https://[redacted]@h",
		"https://admin:p@w@h/x":            "https://[redacted]@h/x",
		"https://tok@h":                    "https://[redacted]@h",
		"https://registry/@types/node":     "https://registry/@types/node",
		"see https://h/x, mail a@b.c":      "see https://h/x, mail a@b.c",
		"https://h:8080/x then mail a@b.c": "https://h:8080/x then mail a@b.c",
	} {
		if got := Value(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
