package tools

import (
	"context"
	"fmt"
	"net/url"
)

// --- sockets ---

type listSocketsInput struct {
	Name       string `json:"name,omitempty" jsonschema:"exact socket name to match"`
	Search     string `json:"search,omitempty" jsonschema:"free-text search over socket names and descriptions"`
	SocketType string `json:"socket_type,omitempty" jsonschema:"socket type, e.g. ssh, database, http, tls, vnc, rdp"`
	Tag        string `json:"tag,omitempty" jsonschema:"tag filter"`
	Page       int    `json:"page,omitempty" jsonschema:"page number, starting at 1"`
	PageSize   int    `json:"page_size,omitempty" jsonschema:"results per page (default 25, max 100)"`
}

func (t *server) listSockets(ctx context.Context, in listSocketsInput) (any, error) {
	q := url.Values{}
	setIf(q, "name", in.Name)
	setIf(q, "search", in.Search)
	setIf(q, "socket_type", in.SocketType)
	setIf(q, "tag", in.Tag)
	pageQuery(q, in.Page, in.PageSize)
	resp, err := t.api.Get(ctx, "/sockets", q)
	if err != nil {
		return nil, err
	}
	body := asMap(resp)
	sockets := []any{}
	for _, s := range asList(body["list"]) {
		sockets = append(sockets, trimSocket(asMap(s)))
	}
	return map[string]any{"sockets": sockets, "pagination": body["pagination"]}, nil
}

func trimSocket(s map[string]any) map[string]any {
	out := pick(s, "socket_id", "name", "display_name", "description", "socket_type", "upstream_type",
		"dnsname", "tags", "recording_enabled", "alive", "connector_managed",
		"private_network_enabled", "private_network_ipv4", "private_network_ipv6")
	conns := []any{}
	for _, c := range asList(s["connectors"]) {
		conns = append(conns, pick(asMap(c), "connector_id", "name"))
	}
	out["connectors"] = conns
	return out
}

type getSocketInput struct {
	SocketIDOrName string `json:"socket_id_or_name" jsonschema:"socket UUID or exact socket name"`
}

func (t *server) getSocket(ctx context.Context, in getSocketInput) (any, error) {
	if err := checkPathName("socket_id_or_name", in.SocketIDOrName); err != nil {
		return nil, err
	}
	resp, err := t.api.Get(ctx, "/socket/"+url.PathEscape(in.SocketIDOrName), nil)
	if err != nil {
		return nil, err
	}
	socket := asMap(resp)
	if socket == nil {
		return nil, fmt.Errorf("unexpected response shape for socket")
	}
	// The secondary endpoints only accept the socket UUID, not the name.
	id := in.SocketIDOrName
	if sid, ok := socket["socket_id"].(string); ok && sid != "" {
		id = sid
	}
	secondaryErrors := map[string]any{}
	for _, sub := range []struct{ key, path string }{
		{"upstream_configurations", "/upstream_configurations"},
		{"connector_details", "/connectors"},
	} {
		r, err := t.api.Get(ctx, "/socket/"+url.PathEscape(id)+sub.path, nil)
		if err != nil {
			secondaryErrors[sub.key] = err.Error()
			continue
		}
		if m := asMap(r); m != nil && m["list"] != nil {
			socket[sub.key] = m["list"]
		} else {
			socket[sub.key] = r
		}
	}
	if len(secondaryErrors) > 0 {
		socket["secondary_errors"] = secondaryErrors
	}
	return socket, nil
}

// --- connectors ---

type listConnectorsInput struct{}

func (t *server) listConnectors(ctx context.Context, _ listConnectorsInput) (any, error) {
	resp, err := t.api.Get(ctx, "/connectors", nil)
	if err != nil {
		return nil, err
	}
	body := asMap(resp)
	conns := []any{}
	for _, c := range asList(body["list"]) {
		conns = append(conns, trimConnector(asMap(c)))
	}
	out := map[string]any{"connectors": conns}
	if p, ok := body["pagination"]; ok {
		out["pagination"] = p
	}
	return out, nil
}

func trimConnector(c map[string]any) map[string]any {
	out := pick(c, "connector_id", "name", "description", "is_connected", "last_seen_at", "created_at",
		"active_tokens", "active_plugins", "sockets", "built_in_ssh_service_enabled")
	meta := []struct {
		key  string
		path []string
	}{
		{"version", []string{"metadata", "connector_internal_metadata", "version"}},
		{"ip_address", []string{"metadata", "connector_internal_metadata", "ip_address"}},
		{"hostname", []string{"metadata", "connector_internal_metadata", "host_metadata", "hostname"}},
		{"os", []string{"metadata", "connector_internal_metadata", "host_metadata", "os"}},
	}
	for _, m := range meta {
		if v := dig(c, m.path...); v != nil {
			out[m.key] = v
		}
	}
	return out
}

// --- audit ---

type listAuditActionsInput struct {
	ActorEmail   string `json:"actor_email,omitempty" jsonschema:"only actions by this user email"`
	ResourceType string `json:"resource_type,omitempty" jsonschema:"resource type, e.g. socket, policy, user, connector"`
	ResourceID   string `json:"resource_id,omitempty" jsonschema:"only actions on this resource id"`
	Page         int    `json:"page,omitempty" jsonschema:"page number, starting at 1"`
	PageSize     int    `json:"page_size,omitempty" jsonschema:"results per page (default 25, max 100)"`
}

func (t *server) listAuditActions(ctx context.Context, in listAuditActionsInput) (any, error) {
	q := url.Values{}
	setIf(q, "actor_email", in.ActorEmail)
	setIf(q, "resource_type", in.ResourceType)
	setIf(q, "resource_id", in.ResourceID)
	pageQuery(q, in.Page, in.PageSize)
	resp, err := t.api.Get(ctx, "/audit_actions", q)
	if err != nil {
		return nil, err
	}
	body := asMap(resp)
	return map[string]any{"actions": body["list"], "pagination": body["pagination"]}, nil
}
