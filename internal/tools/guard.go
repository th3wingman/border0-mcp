package tools

import (
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// DefaultProtectedNames is used when no protected names are configured: the
// socket this server is normally published through.
var DefaultProtectedNames = []string{"border0-mcp"}

// updateAnnots marks tools that overwrite existing state.
var updateAnnots = &mcp.ToolAnnotations{DestructiveHint: &trueValue, IdempotentHint: true, OpenWorldHint: &falseValue}

// annotated returns a copy of a with the title set.
func annotated(a *mcp.ToolAnnotations, title string) *mcp.ToolAnnotations {
	c := *a
	c.Title = title
	return &c
}

// checkProtected refuses to change a resource when any of its identifiers
// (name or id) is on the protected list. Pass the identifiers the API
// returned, not only the one the caller supplied.
func (t *server) checkProtected(kind string, identifiers ...string) error {
	for _, id := range identifiers {
		if id == "" {
			continue
		}
		for _, p := range t.cfg.ProtectedNames {
			if strings.EqualFold(strings.TrimSpace(p), id) {
				return fmt.Errorf("refusing to change %s %q: it is on this server's protected list", kind, id)
			}
		}
	}
	return nil
}

// confirmName guards deletes: the caller must repeat the resource's name.
func confirmName(kind, given, actual string) error {
	if actual == "" {
		return fmt.Errorf("API returned no name for this %s; refusing to delete it", kind)
	}
	if given != actual {
		return fmt.Errorf("confirm_name does not match: this %s is named %q", kind, actual)
	}
	return nil
}

// checkReservedTags refuses to put this server's sandbox marker on a socket
// that is not already a sandbox socket. delete_sandbox_socket trusts the marker,
// so setting it here would bypass the delete switch. existing may be nil.
func checkReservedTags(tags map[string]string, existing map[string]any) error {
	if existing[tagManagedByKey] == tagManagedByValue && existing[tagSandboxKey] == tagSandboxValue {
		return nil
	}
	for k, v := range tags {
		if strings.TrimSpace(k) == tagManagedByKey && strings.TrimSpace(v) == tagManagedByValue {
			return fmt.Errorf("tag %s=%s is reserved for create_sandbox_socket", tagManagedByKey, tagManagedByValue)
		}
	}
	return nil
}

// checkPathName rejects names that could address a different API path. Escaping
// is not enough: "." and ".." are not escaped, and a server may decode %2F
// before routing.
func checkPathName(field, name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("%s is required", field)
	}
	if name == "." || name == ".." || strings.ContainsAny(name, "/\\?#%") {
		return fmt.Errorf("%s is not a valid name or id", field)
	}
	return nil
}
