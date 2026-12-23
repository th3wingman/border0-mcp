// Package redact removes secrets from decoded JSON before it is returned to an
// MCP client. It is the trust boundary for every tool: all tool output must
// pass through Value.
package redact

import (
	"fmt"
	"regexp"
	"strings"
)

// Placeholder replaces any redacted string.
const Placeholder = "[redacted]"

// maxCertBytes is the size above which a PEM certificate is dropped from output.
const maxCertBytes = 1500

var sensitiveKeyParts = []string{
	"password", "secret", "private_key", "privatekey", "passphrase",
	"token", "credential", "access_key", "api_key", "auth_key", "client_key",
	// The SDK's TLS auth block names its private key just "key".
	"tls_auth",
}

var sensitiveKeyNames = map[string]bool{
	"sshkey": true, "upstream_key": true,
	// HTTP header names, for headers held as an object.
	"authorization": true, "proxy-authorization": true, "cookie": true, "set-cookie": true, "x-api-key": true,
}

// urlUserinfoRE matches the user:password part of a URL, with or without a
// scheme. The second form catches malformed URLs with a raw "/", "?" or "#" in
// the password; it may also hide part of a URL with a port and an "@" in its path.
var urlUserinfoRE = regexp.MustCompile(`//(?:[^/?#\s]*@|[^/?#\s@:]*:[^\s@]*@)`)

// OneTimeSecret marks a secret that a tool returns on purpose because the API
// shows it only once (a new token, a new auth key). Value passes it through
// unchanged. Never convert data read back from the API to this type.
type OneTimeSecret string

func sensitiveKey(key string) bool {
	k := strings.ToLower(key)
	if sensitiveKeyNames[k] {
		return true
	}
	for _, part := range sensitiveKeyParts {
		if strings.Contains(k, part) {
			return true
		}
	}
	return false
}

// Value returns a redacted deep copy of v, which must be generic decoded JSON
// (map[string]any, []any, string, number, bool, nil).
//
// A non-empty string under a sensitive key becomes Placeholder. When a
// sensitive key holds an object or array, every non-empty string leaf below it
// is redacted and the structure is kept. Numbers, booleans, nulls and empty
// strings are left alone. In a "headers" array every "value" is redacted, since
// headers configured on a service often carry credentials. The user:password
// part of a URL is replaced in any string. Independently of the key, strings containing a PEM
// private key marker are redacted and very long PEM certificates are omitted.
func Value(v any) any { return walk(v, false) }

func walk(v any, sensitive bool) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if list, ok := val.([]any); ok && strings.EqualFold(k, "headers") {
				out[k] = walkHeaders(list, sensitive)
				continue
			}
			out[k] = walk(val, sensitive || sensitiveKey(k))
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = walk(val, sensitive)
		}
		return out
	case string:
		if strings.Contains(t, "PRIVATE KEY-----") {
			return Placeholder
		}
		if t == "" {
			return t
		}
		if sensitive {
			return Placeholder
		}
		t = urlUserinfoRE.ReplaceAllString(t, "//"+Placeholder+"@")
		if len(t) > maxCertBytes && strings.Contains(t, "-----BEGIN CERTIFICATE-----") {
			return fmt.Sprintf("[omitted %d bytes]", len(t))
		}
		return t
	default:
		return v
	}
}

// walkHeaders redacts the values of a list of {"key": ..., "value": ...} objects.
func walkHeaders(list []any, sensitive bool) []any {
	out := make([]any, len(list))
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			out[i] = walk(item, sensitive)
			continue
		}
		h := make(map[string]any, len(m))
		for k, v := range m {
			h[k] = walk(v, sensitive || strings.HasPrefix(strings.ToLower(k), "value") || sensitiveKey(k))
		}
		out[i] = h
	}
	return out
}
