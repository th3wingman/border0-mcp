package tools

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const serviceAccountsPath = "/organizations/iam/service_accounts"

// serviceAccountRoles are the roles the API accepts for service accounts.
var serviceAccountRoles = []string{"client", "read only", "service manager", "policy manager", "member", "admin"}

const adminRoleWarning = "Tokens of a service account with the admin role carry full organization rights."

func (t *server) registerIAMTools(s *mcp.Server) {
	add(s, "list_service_accounts", "List service accounts",
		"List service accounts (non-human identities used for API access) with role, active flag and last-seen time. "+
			"Filter with search; page with page/page_size.",
		t.listServiceAccounts)
	add(s, "get_service_account", "Get service account",
		"Get one service account by name: description, role, active flag, timestamps.",
		t.getServiceAccount)
	add(s, "list_service_account_tokens", "List service account tokens",
		"List the tokens of a service account (by name): id, name, creation and expiry metadata. Token values are never returned.",
		t.listServiceAccountTokens)
	if !t.cfg.EnableIAM {
		return
	}
	roles := strings.Join(serviceAccountRoles, ", ")
	addWithAnnotations(s, "create_service_account", "Create service account",
		"Create a service account with a role ("+roles+"). It is created active; active: false deactivates it right after. "+
			adminRoleWarning,
		annotated(createAnnots, "Create service account"), t.createServiceAccount)
	addWithAnnotations(s, "update_service_account", "Update service account",
		"Change a service account's description, role or active flag (by name; it cannot be renamed). Omitted fields keep their "+
			"current value; an empty description clears it. "+adminRoleWarning,
		annotated(updateAnnots, "Update service account"), t.updateServiceAccount)
	addWithAnnotations(s, "delete_service_account", "Delete service account",
		"Delete a service account by name; confirm_name must repeat the name. All its tokens stop working.",
		annotated(destroyAnnots, "Delete service account"), t.deleteServiceAccount)
	addWithAnnotations(s, "create_service_account_token", "Create service account token",
		"Create an API token for a service account. Pass exactly one of expires_at (RFC3339, in the future) or no_expiry: true. "+
			"The token acts with the account's role; "+strings.ToLower(adminRoleWarning[:1])+adminRoleWarning[1:]+
			" The token is returned once in this result: do not log or share it.",
		annotated(createAnnots, "Create service account token"), t.createServiceAccountToken)
	addWithAnnotations(s, "delete_service_account_token", "Delete service account token",
		"Revoke a service account token by account name and token id; confirm_name must repeat the token's name "+
			"(see list_service_account_tokens).",
		annotated(destroyAnnots, "Delete service account token"), t.deleteServiceAccountToken)
}

func serviceAccountPath(name string) string { return serviceAccountsPath + "/" + url.PathEscape(name) }

func trimServiceAccount(m map[string]any) map[string]any {
	return pick(m, "service_account_id", "name", "description", "role", "active", "created_at", "updated_at", "last_seen_at")
}

func validateRole(role string) error {
	for _, r := range serviceAccountRoles {
		if role == r {
			return nil
		}
	}
	return fmt.Errorf("role must be one of: %s; got %q", strings.Join(serviceAccountRoles, ", "), role)
}

func slugError(field string) error {
	return fmt.Errorf("%s must be lowercase letters, digits and '-', 1-63 characters, starting and ending with a letter or digit", field)
}

// fetchServiceAccount GETs a service account and returns it with its id and name.
func (t *server) fetchServiceAccount(ctx context.Context, name string) (map[string]any, string, string, error) {
	if err := checkPathName("name", name); err != nil {
		return nil, "", "", err
	}
	resp, err := t.api.Get(ctx, serviceAccountPath(name), nil)
	if err != nil {
		return nil, "", "", iamHint(err)
	}
	sa := asMap(resp)
	actual, _ := sa["name"].(string)
	if actual == "" {
		return nil, "", "", fmt.Errorf("API returned no name for service account %q", name)
	}
	id, _ := sa["service_account_id"].(string)
	return sa, id, actual, nil
}

type listServiceAccountsInput struct {
	Search   string `json:"search,omitempty" jsonschema:"free-text search over names and descriptions"`
	Page     int    `json:"page,omitempty" jsonschema:"page number, starting at 1"`
	PageSize int    `json:"page_size,omitempty" jsonschema:"results per page (default 25, max 100)"`
}

func (t *server) listServiceAccounts(ctx context.Context, in listServiceAccountsInput) (any, error) {
	q := url.Values{}
	setIf(q, "search", in.Search)
	pageQuery(q, in.Page, in.PageSize)
	resp, err := t.api.Get(ctx, serviceAccountsPath, q)
	if err != nil {
		return nil, iamHint(err)
	}
	body := asMap(resp)
	list := []any{}
	for _, sa := range asList(body["list"]) {
		list = append(list, trimServiceAccount(asMap(sa)))
	}
	out := map[string]any{"service_accounts": list}
	if p, ok := body["pagination"]; ok {
		out["pagination"] = p
	}
	return out, nil
}

type serviceAccountNameInput struct {
	Name string `json:"name" jsonschema:"service account name"`
}

func (t *server) getServiceAccount(ctx context.Context, in serviceAccountNameInput) (any, error) {
	sa, _, _, err := t.fetchServiceAccount(ctx, in.Name)
	if err != nil {
		return nil, err
	}
	return trimServiceAccount(sa), nil
}

func (t *server) listServiceAccountTokens(ctx context.Context, in serviceAccountNameInput) (any, error) {
	if err := checkPathName("name", in.Name); err != nil {
		return nil, err
	}
	resp, err := t.api.Get(ctx, serviceAccountPath(in.Name)+"/tokens", nil)
	if err != nil {
		return nil, iamHint(err)
	}
	// Output keys avoid "token" so that redaction keeps ids and names.
	items := []any{}
	for _, tok := range asList(asMap(resp)["list"]) {
		items = append(items, tokenMetadata(asMap(tok)))
	}
	return map[string]any{"service_account": in.Name, "items": items, "count": len(items)}, nil
}

type createServiceAccountInput struct {
	Name        string `json:"name" jsonschema:"account name: lowercase letters, digits and '-', 1-63 characters"`
	Description string `json:"description,omitempty" jsonschema:"optional description"`
	Role        string `json:"role" jsonschema:"one of: client, read only, service manager, policy manager, member, admin (admin = full organization rights)"`
	Active      *bool  `json:"active,omitempty" jsonschema:"default true; false deactivates the account right after creating it"`
}

type createServiceAccountBody struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Role        string `json:"role"`
}

// serviceAccountUpdateBody is the PUT body; it replaces all three fields.
type serviceAccountUpdateBody struct {
	Description string `json:"description"`
	Role        string `json:"role"`
	Active      bool   `json:"active"`
}

func (t *server) createServiceAccount(ctx context.Context, in createServiceAccountInput) (any, error) {
	if !dnsLabelRE.MatchString(in.Name) {
		return nil, slugError("name")
	}
	if err := validateRole(in.Role); err != nil {
		return nil, err
	}
	if err := t.checkProtected("service account", in.Name); err != nil {
		return nil, err
	}
	resp, err := t.api.Send(ctx, http.MethodPost, serviceAccountsPath,
		createServiceAccountBody{Name: in.Name, Description: in.Description, Role: in.Role})
	if err != nil {
		return nil, iamHint(err)
	}
	sa := trimServiceAccount(asMap(resp))
	if in.Active == nil || *in.Active {
		return map[string]any{"service_account": sa}, nil
	}
	resp, err = t.api.Send(ctx, http.MethodPut, serviceAccountPath(in.Name),
		serviceAccountUpdateBody{Description: in.Description, Role: in.Role, Active: false})
	if err != nil {
		return nil, fmt.Errorf("service account %q was created and is ACTIVE: deactivating it failed: %w; "+
			"retry with update_service_account active: false", in.Name, iamHint(err))
	}
	return map[string]any{"service_account": trimServiceAccount(asMap(resp))}, nil
}

type updateServiceAccountInput struct {
	Name        string  `json:"name" jsonschema:"service account name (cannot be changed)"`
	Description *string `json:"description,omitempty" jsonschema:"new description; omit to keep, empty string clears"`
	Role        *string `json:"role,omitempty" jsonschema:"new role: client, read only, service manager, policy manager, member, admin; omit to keep"`
	Active      *bool   `json:"active,omitempty" jsonschema:"activate or deactivate; omit to keep"`
}

func (t *server) updateServiceAccount(ctx context.Context, in updateServiceAccountInput) (any, error) {
	if in.Description == nil && in.Role == nil && in.Active == nil {
		return nil, fmt.Errorf("nothing to change: pass at least one of description, role, active")
	}
	if in.Role != nil {
		if err := validateRole(*in.Role); err != nil {
			return nil, err
		}
	}
	sa, id, name, err := t.fetchServiceAccount(ctx, in.Name)
	if err != nil {
		return nil, err
	}
	if err := t.checkProtected("service account", id, name); err != nil {
		return nil, err
	}
	// PUT replaces everything: start from the current values.
	body := serviceAccountUpdateBody{}
	body.Description, _ = sa["description"].(string)
	body.Role, _ = sa["role"].(string)
	active, ok := sa["active"].(bool)
	if body.Role == "" || !ok {
		return nil, fmt.Errorf("API did not return the current role and active flag of %q; refusing a full-replacement update", name)
	}
	body.Active = active
	if in.Description != nil {
		body.Description = *in.Description
	}
	if in.Role != nil {
		body.Role = *in.Role
	}
	if in.Active != nil {
		body.Active = *in.Active
	}
	resp, err := t.api.Send(ctx, http.MethodPut, serviceAccountPath(name), body)
	if err != nil {
		return nil, iamHint(err)
	}
	return map[string]any{"service_account": trimServiceAccount(asMap(resp))}, nil
}

type deleteServiceAccountInput struct {
	Name        string `json:"name" jsonschema:"service account name"`
	ConfirmName string `json:"confirm_name" jsonschema:"the account name, repeated to confirm the delete"`
}

func (t *server) deleteServiceAccount(ctx context.Context, in deleteServiceAccountInput) (any, error) {
	_, id, name, err := t.fetchServiceAccount(ctx, in.Name)
	if err != nil {
		return nil, err
	}
	if err := t.checkProtected("service account", id, name); err != nil {
		return nil, err
	}
	if err := confirmName("service account", in.ConfirmName, name); err != nil {
		return nil, err
	}
	if _, err := t.api.Send(ctx, http.MethodDelete, serviceAccountPath(name), nil); err != nil {
		return nil, iamHint(err)
	}
	return map[string]any{"deleted": true, "name": name, "service_account_id": id}, nil
}

type createServiceAccountTokenInput struct {
	Name      string `json:"name" jsonschema:"service account name"`
	TokenName string `json:"token_name" jsonschema:"token name: lowercase letters, digits and '-', 1-63 characters"`
	ExpiresAt string `json:"expires_at,omitempty" jsonschema:"expiry time, RFC3339 in the future; omit only with no_expiry: true"`
	NoExpiry  bool   `json:"no_expiry,omitempty" jsonschema:"true for a token that never expires; exactly one of expires_at or no_expiry is required"`
}

type createServiceAccountTokenBody struct {
	Name      string `json:"name"`
	ExpiresAt *int64 `json:"expires_at,omitempty"`
}

func (t *server) createServiceAccountToken(ctx context.Context, in createServiceAccountTokenInput) (any, error) {
	if !dnsLabelRE.MatchString(in.TokenName) {
		return nil, slugError("token_name")
	}
	exp, err := tokenExpiry(in.ExpiresAt, in.NoExpiry, time.Now())
	if err != nil {
		return nil, err
	}
	sa, id, name, err := t.fetchServiceAccount(ctx, in.Name)
	if err != nil {
		return nil, err
	}
	if err := t.checkProtected("service account", id, name); err != nil {
		return nil, err
	}
	resp, err := t.api.Send(ctx, http.MethodPost, serviceAccountPath(name)+"/tokens", createServiceAccountTokenBody{Name: in.TokenName, ExpiresAt: exp})
	if err != nil {
		return nil, iamHint(err)
	}
	out, err := newTokenResult(resp)
	if err != nil {
		return nil, err
	}
	out["service_account"] = name
	out["role"] = sa["role"]
	return out, nil
}

type deleteServiceAccountTokenInput struct {
	Name        string `json:"name" jsonschema:"service account name"`
	TokenID     string `json:"token_id" jsonschema:"token id from list_service_account_tokens"`
	ConfirmName string `json:"confirm_name" jsonschema:"the token's name, repeated to confirm the delete"`
}

func (t *server) deleteServiceAccountToken(ctx context.Context, in deleteServiceAccountTokenInput) (any, error) {
	if in.TokenID == "" {
		return nil, fmt.Errorf("token_id is required (see list_service_account_tokens)")
	}
	_, id, name, err := t.fetchServiceAccount(ctx, in.Name)
	if err != nil {
		return nil, err
	}
	if err := t.checkProtected("service account", id, name); err != nil {
		return nil, err
	}
	resp, err := t.api.Get(ctx, serviceAccountPath(name)+"/tokens", nil)
	if err != nil {
		return nil, iamHint(err)
	}
	tok := findToken(resp, in.TokenID)
	if tok == nil {
		return nil, fmt.Errorf("service account %q has no token with id %q (see list_service_account_tokens)", name, in.TokenID)
	}
	tokName, _ := tok["name"].(string)
	if err := confirmName("service account token", in.ConfirmName, tokName); err != nil {
		return nil, err
	}
	if _, err := t.api.Send(ctx, http.MethodDelete, serviceAccountPath(name)+"/tokens/"+url.PathEscape(in.TokenID), nil); err != nil {
		return nil, iamHint(err)
	}
	return map[string]any{"deleted": true, "service_account": name, "id": in.TokenID, "name": tokName}, nil
}
