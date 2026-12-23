package tools

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/th3wingman/border0-mcp/internal/b0api"
	"github.com/th3wingman/border0-mcp/internal/redact"
)

const oneTimeSecretNote = "Shown once: the API cannot return it again. Do not log or share it."

func (t *server) registerConnectorTools(s *mcp.Server) {
	add(s, "get_connector", "Get connector details",
		"Get one connector by UUID: name, description, connection status, version, host info and whether the built-in SSH service "+
			"is enabled (with its socket id). Never returns tokens or auth keys.",
		t.getConnector)
	listTokens := "List the tokens of one connector (by UUID): id, name, creation and expiry metadata. Token values are never returned."
	if t.cfg.EnableIAM {
		listTokens += " Use the id and name with delete_connector_token."
	}
	add(s, "list_connector_tokens", "List connector tokens", listTokens, t.listConnectorTokens)
	if t.cfg.EnableWrites {
		addWithAnnotations(s, "create_connector", "Create connector",
			"Create a connector (name: lowercase letters, digits, '-'). Optionally enable its built-in SSH service. "+
				"In Tailscale-managed organizations the result includes a one-time tailscale_auth_key needed to install the connector: "+
				"it is shown once, do not log or share it.",
			annotated(createAnnots, "Create connector"), t.createConnector)
		addWithAnnotations(s, "update_connector", "Update connector",
			"Change a connector's name, description or built-in SSH service (by connector UUID). Only the fields you pass change. "+
				"Disabling the built-in SSH service DELETES its socket and configuration, so it also needs the delete switch.",
			annotated(updateAnnots, "Update connector"), t.updateConnector)
	}
	if t.cfg.EnableDeletes {
		addWithAnnotations(s, "delete_connector", "Delete connector",
			"Delete a connector by UUID; confirm_name must repeat its name. Also removes its built-in SSH socket and tailnet device. "+
				"Sockets that used this connector lose it and may become unreachable.",
			annotated(destroyAnnots, "Delete connector"), t.deleteConnector)
	}
	if t.cfg.EnableIAM {
		addWithAnnotations(s, "create_connector_token", "Create connector token",
			"Create a token a connector uses to authenticate. Pass exactly one of expires_at (RFC3339, in the future) or no_expiry: true. "+
				"The token is returned once in this result: do not log or share it.",
			annotated(createAnnots, "Create connector token"), t.createConnectorToken)
		addWithAnnotations(s, "delete_connector_token", "Delete connector token",
			"Revoke a connector token by connector UUID and token id; confirm_name must repeat the token's name (see list_connector_tokens). "+
				"A connector running with this token loses access.",
			annotated(destroyAnnots, "Delete connector token"), t.deleteConnectorToken)
	}
}

// fetchConnector GETs a connector by UUID and returns it with its id and name.
func (t *server) fetchConnector(ctx context.Context, connectorID string) (map[string]any, string, string, error) {
	if !uuidRE.MatchString(connectorID) {
		return nil, "", "", fmt.Errorf("connector_id must be a UUID (see list_connectors)")
	}
	resp, err := t.api.Get(ctx, "/connector/"+url.PathEscape(connectorID), nil)
	if err != nil {
		return nil, "", "", err
	}
	c := asMap(resp)
	id, _ := c["connector_id"].(string)
	if !uuidRE.MatchString(id) {
		return nil, "", "", fmt.Errorf("API returned an unexpected connector id")
	}
	name, _ := c["name"].(string)
	if name == "" {
		return nil, "", "", fmt.Errorf("API returned no name for this connector")
	}
	return c, id, name, nil
}

// connectorDetails trims a connector and adds its built-in SSH socket, if any.
func connectorDetails(c map[string]any) map[string]any {
	out := trimConnector(c)
	if b := asMap(c["built_in_ssh_service"]); b != nil {
		out["built_in_ssh_service"] = pick(b, "socket_id", "name")
	}
	return out
}

type getConnectorInput struct {
	ConnectorID string `json:"connector_id" jsonschema:"connector UUID (see list_connectors)"`
}

func (t *server) getConnector(ctx context.Context, in getConnectorInput) (any, error) {
	c, _, _, err := t.fetchConnector(ctx, in.ConnectorID)
	if err != nil {
		return nil, err
	}
	return connectorDetails(c), nil
}

// tokenMetadata returns the non-secret fields of a token list entry. It never
// copies the token value.
func tokenMetadata(tok map[string]any) map[string]any {
	return pick(tok, "id", "name", "created_at", "created_by", "expires_at", "last_used_at")
}

type listConnectorTokensInput struct {
	ConnectorID string `json:"connector_id" jsonschema:"connector UUID"`
}

func (t *server) listConnectorTokens(ctx context.Context, in listConnectorTokensInput) (any, error) {
	if !uuidRE.MatchString(in.ConnectorID) {
		return nil, fmt.Errorf("connector_id must be a UUID (see list_connectors)")
	}
	resp, err := t.api.Get(ctx, "/connector/"+url.PathEscape(in.ConnectorID)+"/tokens", nil)
	if err != nil {
		return nil, iamHint(err)
	}
	// Output keys avoid "token": the redaction pass would blank every string
	// below such a key, including ids and names.
	items := []any{}
	for _, tok := range asList(asMap(resp)["list"]) {
		items = append(items, tokenMetadata(asMap(tok)))
	}
	return map[string]any{"connector_id": in.ConnectorID, "items": items, "count": len(items)}, nil
}

type createConnectorInput struct {
	Name                     string `json:"name" jsonschema:"connector name: lowercase letters, digits and '-', 1-63 characters"`
	Description              string `json:"description,omitempty" jsonschema:"optional description"`
	BuiltInSSHServiceEnabled bool   `json:"built_in_ssh_service_enabled,omitempty" jsonschema:"enable the connector's built-in SSH service (creates a connector-managed socket)"`
}

type createConnectorBody struct {
	Name                     string `json:"name"`
	Description              string `json:"description,omitempty"`
	BuiltInSSHServiceEnabled bool   `json:"built_in_ssh_service_enabled"`
}

func (t *server) createConnector(ctx context.Context, in createConnectorInput) (any, error) {
	if !dnsLabelRE.MatchString(in.Name) {
		return nil, fmt.Errorf("name must be lowercase letters, digits and '-', 1-63 characters, starting and ending with a letter or digit")
	}
	if err := t.checkProtected("connector", in.Name); err != nil {
		return nil, err
	}
	resp, err := t.api.Send(ctx, http.MethodPost, "/connector",
		createConnectorBody{Name: in.Name, Description: in.Description, BuiltInSSHServiceEnabled: in.BuiltInSSHServiceEnabled})
	if err != nil {
		return nil, err
	}
	c := asMap(resp)
	out := map[string]any{"connector": connectorDetails(c)}
	ak := asMap(c["tailscale_auth_key"])
	if key, _ := ak["key"].(string); key != "" {
		out["tailscale_auth_key"] = redact.OneTimeSecret(key)
		// Not under a key containing "auth_key", which would be redacted.
		if exp, ok := ak["expires"]; ok {
			out["tailscale_key_expires"] = exp
		}
		out["note"] = "tailscale_auth_key is needed to install this connector. " + oneTimeSecretNote
	}
	return out, nil
}

type updateConnectorInput struct {
	ConnectorID              string  `json:"connector_id" jsonschema:"connector UUID"`
	Name                     *string `json:"name,omitempty" jsonschema:"new name (lowercase letters, digits, '-'); omit to keep"`
	Description              *string `json:"description,omitempty" jsonschema:"new description; omit to keep, empty string clears"`
	BuiltInSSHServiceEnabled *bool   `json:"built_in_ssh_service_enabled,omitempty" jsonschema:"enable or disable the built-in SSH service; false DELETES its socket (needs the delete switch); omit to keep"`
}

type updateConnectorBody struct {
	ConnectorID              string  `json:"connector_id"`
	Name                     *string `json:"name,omitempty"`
	Description              *string `json:"description,omitempty"`
	BuiltInSSHServiceEnabled *bool   `json:"built_in_ssh_service_enabled,omitempty"`
}

func (t *server) updateConnector(ctx context.Context, in updateConnectorInput) (any, error) {
	if in.Name == nil && in.Description == nil && in.BuiltInSSHServiceEnabled == nil {
		return nil, fmt.Errorf("nothing to change: pass at least one of name, description, built_in_ssh_service_enabled")
	}
	if in.Name != nil && !dnsLabelRE.MatchString(*in.Name) {
		return nil, fmt.Errorf("name must be lowercase letters, digits and '-', 1-63 characters, starting and ending with a letter or digit")
	}
	c, id, name, err := t.fetchConnector(ctx, in.ConnectorID)
	if err != nil {
		return nil, err
	}
	newName := ""
	if in.Name != nil {
		newName = *in.Name
	}
	if err := t.checkProtected("connector", id, name, newName); err != nil {
		return nil, err
	}
	disablingSSH := false
	if in.BuiltInSSHServiceEnabled != nil && !*in.BuiltInSSHServiceEnabled {
		if mayHaveBuiltInSocket(c) {
			disablingSSH = true
			if err := t.checkBuiltInSocket(ctx, c, "disable the built-in SSH service of"); err != nil {
				return nil, err
			}
		}
	}
	body := updateConnectorBody{ConnectorID: id, Name: in.Name, Description: in.Description, BuiltInSSHServiceEnabled: in.BuiltInSSHServiceEnabled}
	resp, err := t.api.Send(ctx, http.MethodPut, "/connector", body)
	if err != nil {
		if newName != "" && newName != name {
			err = serverErrorHint(err, "Border0 cannot rename a connector in a Tailscale-managed organization when BORDER0_TOKEN belongs to a service account; "+
				"rename it in the portal as a user. Other changes work without the rename")
		}
		return nil, err
	}
	out := map[string]any{"connector": connectorDetails(asMap(resp))}
	if disablingSSH {
		out["note"] = "The built-in SSH service was disabled: its socket and configuration were deleted."
	}
	return out, nil
}

// mayHaveBuiltInSocket is false only when the API says clearly that the
// connector has no built-in SSH socket.
func mayHaveBuiltInSocket(c map[string]any) bool {
	enabled, ok := c["built_in_ssh_service_enabled"].(bool)
	return !ok || enabled || c["built_in_ssh_service"] != nil
}

// checkBuiltInSocket guards an action that deletes the connector's built-in
// SSH socket: the delete switch must be on and the socket must not be
// protected. A connector with the service enabled but no identifiable socket
// is refused, because its protection cannot be checked.
func (t *server) checkBuiltInSocket(ctx context.Context, c map[string]any, action string) error {
	if !t.cfg.EnableDeletes {
		return fmt.Errorf("refusing to %s this connector: that deletes its built-in SSH socket, and deletes are disabled on this server (BORDER0_MCP_ENABLE_DELETES)", action)
	}
	b := asMap(c["built_in_ssh_service"])
	sid, _ := b["socket_id"].(string)
	if !uuidRE.MatchString(sid) {
		return fmt.Errorf("refusing to %s this connector: the API did not return the id of its built-in SSH socket", action)
	}
	sname, _ := b["name"].(string)
	if sname == "" {
		resp, err := t.api.Get(ctx, "/socket/"+url.PathEscape(sid), nil)
		if err != nil {
			return fmt.Errorf("looking up the built-in SSH socket: %w", err)
		}
		if sname, _ = asMap(resp)["name"].(string); sname == "" {
			return fmt.Errorf("refusing to %s this connector: the API returned no name for its built-in SSH socket", action)
		}
	}
	return t.checkProtected("socket", sid, sname)
}

// checkAttachedSockets refuses when a protected socket uses the connector:
// deleting the connector could leave that socket unreachable.
func (t *server) checkAttachedSockets(ctx context.Context, connectorID string) error {
	resp, err := t.api.Get(ctx, "/connector/"+connectorID+"/sockets", nil)
	if err != nil {
		return fmt.Errorf("refusing to delete this connector: its sockets could not be checked: %w", err)
	}
	list, ok := asMap(resp)["list"].([]any)
	if !ok {
		return fmt.Errorf("refusing to delete this connector: the API did not return its sockets")
	}
	for _, s := range list {
		id, _ := asMap(s)["socket_id"].(string)
		name, _ := asMap(s)["name"].(string)
		if id == "" || name == "" {
			return fmt.Errorf("refusing to delete this connector: the API returned a socket without id or name")
		}
		if err := t.checkProtected("socket", id, name); err != nil {
			return fmt.Errorf("this connector serves a protected socket: %w", err)
		}
	}
	return nil
}

type deleteConnectorInput struct {
	ConnectorID string `json:"connector_id" jsonschema:"connector UUID"`
	ConfirmName string `json:"confirm_name" jsonschema:"the connector's current name, repeated to confirm the delete"`
}

func (t *server) deleteConnector(ctx context.Context, in deleteConnectorInput) (any, error) {
	c, id, name, err := t.fetchConnector(ctx, in.ConnectorID)
	if err != nil {
		return nil, err
	}
	if err := t.checkProtected("connector", id, name); err != nil {
		return nil, err
	}
	if mayHaveBuiltInSocket(c) {
		if err := t.checkBuiltInSocket(ctx, c, "delete"); err != nil {
			return nil, err
		}
	}
	if err := confirmName("connector", in.ConfirmName, name); err != nil {
		return nil, err
	}
	if err := t.checkAttachedSockets(ctx, id); err != nil {
		return nil, err
	}
	if _, err := t.api.Send(ctx, http.MethodDelete, "/connector/"+url.PathEscape(id), nil); err != nil {
		return nil, err
	}
	return map[string]any{
		"deleted": true, "connector_id": id, "name": name,
		"note": "Sockets that used this connector no longer have it and may be unreachable; its built-in SSH socket (if any) was removed.",
	}, nil
}

// --- tokens (shared by connector and service account tokens) ---

// tokenExpiry validates the expiry inputs and returns unix seconds, or nil for
// a token that never expires.
func tokenExpiry(expiresAt string, noExpiry bool, now time.Time) (*int64, error) {
	switch {
	case expiresAt != "" && noExpiry:
		return nil, fmt.Errorf("pass either expires_at or no_expiry: true, not both")
	case expiresAt == "" && !noExpiry:
		return nil, fmt.Errorf("expiry is required: pass expires_at (RFC3339, e.g. 2030-01-31T00:00:00Z) or no_expiry: true")
	case noExpiry:
		return nil, nil
	}
	ts, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return nil, fmt.Errorf("expires_at must be RFC3339, e.g. 2030-01-31T00:00:00Z")
	}
	if ts.Unix() <= now.Unix() { // the API takes whole seconds
		return nil, fmt.Errorf("expires_at must be in the future")
	}
	u := ts.Unix()
	return &u, nil
}

// newTokenResult builds a create-token result. The token value is the only
// one-time secret; it is never read back from any list or get.
func newTokenResult(resp any) (map[string]any, error) {
	m := asMap(resp)
	tok, _ := m["token"].(string)
	if tok == "" {
		return nil, fmt.Errorf("API returned no token value; check the token list before creating another")
	}
	out := pick(m, "id", "name", "created_at", "expires_at")
	out["token"] = redact.OneTimeSecret(tok)
	out["note"] = "token: " + oneTimeSecretNote
	return out, nil
}

// iamHint adds a hint to 403 responses from IAM endpoints.
func iamHint(err error) error {
	var ae *b0api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusForbidden {
		return fmt.Errorf("%w (hint: BORDER0_TOKEN needs the admin role for this call)", err)
	}
	return err
}

type createConnectorTokenInput struct {
	ConnectorID string `json:"connector_id" jsonschema:"connector UUID"`
	Name        string `json:"name" jsonschema:"token name: lowercase letters, digits and '-', 1-63 characters"`
	ExpiresAt   string `json:"expires_at,omitempty" jsonschema:"expiry time, RFC3339 in the future; omit only with no_expiry: true"`
	NoExpiry    bool   `json:"no_expiry,omitempty" jsonschema:"true for a token that never expires; exactly one of expires_at or no_expiry is required"`
}

type createConnectorTokenBody struct {
	ConnectorID string `json:"connector_id"`
	Name        string `json:"name"`
	ExpiresAt   *int64 `json:"expires_at,omitempty"`
}

func (t *server) createConnectorToken(ctx context.Context, in createConnectorTokenInput) (any, error) {
	if !dnsLabelRE.MatchString(in.Name) {
		return nil, fmt.Errorf("name must be lowercase letters, digits and '-', 1-63 characters, starting and ending with a letter or digit")
	}
	exp, err := tokenExpiry(in.ExpiresAt, in.NoExpiry, time.Now())
	if err != nil {
		return nil, err
	}
	_, id, name, err := t.fetchConnector(ctx, in.ConnectorID)
	if err != nil {
		return nil, err
	}
	if err := t.checkProtected("connector", id, name); err != nil {
		return nil, err
	}
	resp, err := t.api.Send(ctx, http.MethodPost, "/connector/token", createConnectorTokenBody{ConnectorID: id, Name: in.Name, ExpiresAt: exp})
	if err != nil {
		return nil, iamHint(err)
	}
	out, err := newTokenResult(resp)
	if err != nil {
		return nil, err
	}
	out["connector_id"] = id
	return out, nil
}

type deleteConnectorTokenInput struct {
	ConnectorID string `json:"connector_id" jsonschema:"connector UUID"`
	TokenID     string `json:"token_id" jsonschema:"token id from list_connector_tokens"`
	ConfirmName string `json:"confirm_name" jsonschema:"the token's name, repeated to confirm the delete"`
}

// findToken returns the entry with the given id from a token list response.
func findToken(resp any, tokenID string) map[string]any {
	for _, tok := range asList(asMap(resp)["list"]) {
		m := asMap(tok)
		if fmt.Sprint(m["id"]) == tokenID {
			return m
		}
	}
	return nil
}

func (t *server) deleteConnectorToken(ctx context.Context, in deleteConnectorTokenInput) (any, error) {
	if in.TokenID == "" {
		return nil, fmt.Errorf("token_id is required (see list_connector_tokens)")
	}
	_, id, name, err := t.fetchConnector(ctx, in.ConnectorID)
	if err != nil {
		return nil, err
	}
	if err := t.checkProtected("connector", id, name); err != nil {
		return nil, err
	}
	resp, err := t.api.Get(ctx, "/connector/"+url.PathEscape(id)+"/tokens", nil)
	if err != nil {
		return nil, iamHint(err)
	}
	tok := findToken(resp, in.TokenID)
	if tok == nil {
		return nil, fmt.Errorf("connector %q has no token with id %q (see list_connector_tokens)", name, in.TokenID)
	}
	tokName, _ := tok["name"].(string)
	if err := confirmName("connector token", in.ConfirmName, tokName); err != nil {
		return nil, err
	}
	if _, err := t.api.Send(ctx, http.MethodDelete, "/connector/"+url.PathEscape(id)+"/token/"+url.PathEscape(in.TokenID), nil); err != nil {
		return nil, iamHint(err)
	}
	return map[string]any{"deleted": true, "connector_id": id, "id": in.TokenID, "name": tokName}, nil
}
