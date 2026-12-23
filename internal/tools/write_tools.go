package tools

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/borderzero/border0-go/types/service"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Tags that mark a socket as created by create_sandbox_socket. Only sockets
// carrying both may be removed by delete_sandbox_socket.
const (
	tagManagedByKey   = "managed_by"
	tagManagedByValue = "border0-mcp"
	tagSandboxKey     = "sandbox"
	tagSandboxValue   = "true"
)

var (
	uuidRE        = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	dnsLabelRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	inviteCodeRE  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	falseValue    = false
	trueValue     = true
	createAnnots  = &mcp.ToolAnnotations{DestructiveHint: &falseValue, OpenWorldHint: &falseValue}
	destroyAnnots = &mcp.ToolAnnotations{DestructiveHint: &trueValue, OpenWorldHint: &falseValue}
)

func (t *server) registerWriteTools(s *mcp.Server) {
	withTitle := func(a *mcp.ToolAnnotations, title string) *mcp.ToolAnnotations {
		c := *a
		c.Title = title
		return &c
	}
	addWithAnnotations(s, "create_connector_invite", "Create connector invite",
		"Create a single-use connector invite (valid 8 hours) and return the invite code. "+
			"Install the Border0 connector on the target host with this code yourself (this server does not touch hosts), then poll get_connector_invite_status. "+
			"The invite code is a secret: do not log or share it.",
		withTitle(createAnnots, "Create connector invite"), t.createConnectorInvite)
	add(s, "get_connector_invite_status", "Connector invite status",
		"Check whether a connector invite has been used. Returns status pending, or installed with the connector id and name. "+
			"Poll every few seconds after running the install command.",
		t.getConnectorInviteStatus)
	addWithAnnotations(s, "create_sandbox_socket", "Create sandbox socket",
		"Create a sandbox socket on a connector that points at one of Border0's public playground servers "+
			"(ssh, http, mysql, postgres, vnc, rdp, tcp). Upstream host, port and credentials are built in. "+
			"Sockets are tagged managed_by=border0-mcp and sandbox=true. The tailnet ACL must grant svc:<name> before anyone can connect.",
		withTitle(createAnnots, "Create sandbox socket"), t.createSandboxSocket)
	addWithAnnotations(s, "delete_sandbox_socket", "Delete sandbox socket",
		"Delete a socket that was created by create_sandbox_socket. Refuses unless the socket has both tags "+
			"managed_by=border0-mcp and sandbox=true.",
		withTitle(destroyAnnots, "Delete sandbox socket"), t.deleteSandboxSocket)
	addWithAnnotations(s, "kill_session", "Kill session",
		"Terminate a live session immediately (needs socket_id and session_id from list_sessions). The user is disconnected.",
		withTitle(destroyAnnots, "Kill session"), t.killSession)
}

// --- connector invites ---

type createConnectorInviteInput struct{}

func (t *server) createConnectorInvite(ctx context.Context, _ createConnectorInviteInput) (any, error) {
	resp, err := t.api.Send(ctx, http.MethodPost, "/connector/install_tokens", nil)
	if err != nil {
		return nil, err
	}
	m := asMap(resp)
	// The API calls the invite code "token"; it is emitted as invite_code so
	// that the redaction pass (which blanks "token") leaves it intact.
	code, _ := m["token"].(string)
	if !inviteCodeRE.MatchString(code) {
		return nil, fmt.Errorf("API returned an unexpected invite code")
	}
	return map[string]any{
		"invite_code": code,
		"expires_at":  m["expires_at"],
		"single_use":  true,
	}, nil
}

type getConnectorInviteStatusInput struct {
	InviteCode string `json:"invite_code" jsonschema:"invite code from create_connector_invite"`
}

func (t *server) getConnectorInviteStatus(ctx context.Context, in getConnectorInviteStatusInput) (any, error) {
	if !inviteCodeRE.MatchString(in.InviteCode) {
		return nil, fmt.Errorf("invite_code is missing or malformed")
	}
	resp, err := t.api.Get(ctx, "/connector/install_tokens/"+url.PathEscape(in.InviteCode), nil)
	if err != nil {
		return nil, err
	}
	m := asMap(resp)
	out := map[string]any{"status": "pending"}
	if exp := dig(m, "install_token", "expires_at"); exp != nil {
		out["expires_at"] = exp
	}
	if conn := asMap(m["connector"]); conn != nil {
		out["status"] = "installed"
		out["connector_id"] = conn["connector_id"]
		out["connector_name"] = conn["name"]
		if v, ok := conn["is_connected"]; ok {
			out["is_connected"] = v
		}
	}
	return out, nil
}

// --- sandbox sockets ---

type sandboxTarget struct {
	hostname    string
	port        uint16
	username    string
	passwordEnv string // empty when the target needs no password
	recording   bool   // whether recording is supported (and on by default)
}

var sandboxTargets = map[string]sandboxTarget{
	"ssh":      {"ssh.playground.border0.io", 22, "border0", "BORDER0_MCP_SANDBOX_PASSWORD_SSH", true},
	"http":     {"http.playground.border0.io", 80, "", "", true},
	"mysql":    {"mysql.playground.border0.io", 3306, "border0", "BORDER0_MCP_SANDBOX_PASSWORD_MYSQL", true},
	"postgres": {"psql.playground.border0.io", 5432, "border0", "BORDER0_MCP_SANDBOX_PASSWORD_POSTGRES", true},
	"vnc":      {"vnc.playground.border0.io", 5900, "", "BORDER0_MCP_SANDBOX_PASSWORD_VNC", true},
	"rdp":      {"rdp.playground.border0.io", 3389, "border0", "BORDER0_MCP_SANDBOX_PASSWORD_RDP", true},
	"tcp":      {"tcp.playground.border0.io", 9000, "", "", false},
}

// createSocketBody is the POST /socket request body.
type createSocketBody struct {
	Name                 string                 `json:"name"`
	Description          string                 `json:"description"`
	SocketType           string                 `json:"socket_type"`
	UpstreamType         string                 `json:"upstream_type"`
	UpstreamHTTPHostname string                 `json:"upstream_http_hostname,omitempty"`
	ConnectorIDs         []string               `json:"connector_ids"`
	RecordingEnabled     bool                   `json:"recording_enabled"`
	Tags                 map[string]string      `json:"tags"`
	UpstreamConfig       *service.Configuration `json:"upstream_configuration"`
}

// buildSandboxSocket returns the create body for a target. password is the
// target's password (empty for targets without one).
func buildSandboxSocket(target, name, connectorID, password string, recording bool) (*createSocketBody, error) {
	tg, ok := sandboxTargets[target]
	if !ok {
		return nil, fmt.Errorf("target must be one of ssh, http, mysql, postgres, vnc, rdp, tcp; got %q", target)
	}
	hp := service.HostnameAndPort{Hostname: tg.hostname, Port: tg.port}
	body := &createSocketBody{
		Name:             name,
		Description:      "Sandbox " + target + " (Border0 public playground), created by border0-mcp",
		ConnectorIDs:     []string{connectorID},
		RecordingEnabled: recording,
		Tags:             map[string]string{tagManagedByKey: tagManagedByValue, tagSandboxKey: tagSandboxValue},
	}
	cfg := &service.Configuration{}
	switch target {
	case "ssh":
		body.SocketType, body.UpstreamType = "ssh", "ssh"
		cfg.ServiceType = service.ServiceTypeSsh
		cfg.SshServiceConfiguration = &service.SshServiceConfiguration{
			SshServiceType: service.SshServiceTypeStandard,
			StandardSshServiceConfiguration: &service.StandardSshServiceConfiguration{
				HostnameAndPort:       hp,
				SshAuthenticationType: service.StandardSshServiceAuthenticationTypeUsernameAndPassword,
				UsernameAndPasswordAuthConfiguration: &service.UsernameAndPasswordAuthConfiguration{
					UsernameProvider: service.UsernameProviderDefined,
					Username:         tg.username,
					Password:         password,
				},
			},
		}
	case "http":
		body.SocketType, body.UpstreamType = "http", "http"
		body.UpstreamHTTPHostname = tg.hostname
		cfg.ServiceType = service.ServiceTypeHttp
		cfg.HttpServiceConfiguration = &service.HttpServiceConfiguration{
			HttpServiceType: service.HttpServiceTypeStandard,
			StandardHttpServiceConfiguration: &service.StandardHttpServiceConfiguration{
				HostnameAndPort: hp,
				Scheme:          "http",
				HostHeader:      tg.hostname,
			},
		}
	case "mysql", "postgres":
		body.SocketType, body.UpstreamType = "database", target
		cfg.ServiceType = service.ServiceTypeDatabase
		protocol := service.DatabaseProtocolMySql
		if target == "postgres" {
			protocol = service.DatabaseProtocolPostgres
		}
		cfg.DatabaseServiceConfiguration = &service.DatabaseServiceConfiguration{
			DatabaseServiceType: service.DatabaseServiceTypeStandard,
			Standard: &service.StandardDatabaseServiceConfiguration{
				HostnameAndPort:    hp,
				DatabaseProtocol:   protocol,
				AuthenticationType: service.DatabaseAuthenticationTypeUsernameAndPassword,
				UsernameAndPasswordAuth: &service.DatabaseUsernameAndPasswordAuthConfiguration{
					UsernameAndPassword: service.UsernameAndPassword{Username: tg.username, Password: password},
				},
			},
		}
	case "vnc":
		body.SocketType, body.UpstreamType = "vnc", "vnc"
		cfg.ServiceType = service.ServiceTypeVnc
		cfg.VncServiceConfiguration = &service.VncServiceConfiguration{HostnameAndPort: hp, Password: password}
	case "rdp":
		body.SocketType, body.UpstreamType = "rdp", "rdp"
		cfg.ServiceType = service.ServiceTypeRdp
		cfg.RdpServiceConfiguration = &service.RdpServiceConfiguration{
			HostnameAndPort:     hp,
			UsernameAndPassword: service.UsernameAndPassword{Username: tg.username, Password: password},
		}
	case "tcp":
		body.SocketType, body.UpstreamType = "tls", "tls"
		cfg.ServiceType = service.ServiceTypeTls
		cfg.TlsServiceConfiguration = &service.TlsServiceConfiguration{
			TlsServiceType:                  service.TlsServiceTypeStandard,
			StandardTlsServiceConfiguration: &service.StandardTlsServiceConfiguration{HostnameAndPort: hp},
		}
	}
	body.UpstreamConfig = cfg
	return body, nil
}

type createSandboxSocketInput struct {
	Target           string `json:"target" jsonschema:"playground server to expose: ssh, http, mysql, postgres, vnc, rdp or tcp"`
	ConnectorID      string `json:"connector_id" jsonschema:"UUID of the connector that will host the socket"`
	Name             string `json:"name,omitempty" jsonschema:"socket name (lowercase letters, digits, '-'; default sandbox-<target>-<first 8 chars of connector id>)"`
	RecordingEnabled *bool  `json:"recording_enabled,omitempty" jsonschema:"record sessions (default true; not supported for tcp)"`
}

func (t *server) createSandboxSocket(ctx context.Context, in createSandboxSocketInput) (any, error) {
	tg, ok := sandboxTargets[in.Target]
	if !ok {
		return nil, fmt.Errorf("target must be one of ssh, http, mysql, postgres, vnc, rdp, tcp; got %q", in.Target)
	}
	if !uuidRE.MatchString(in.ConnectorID) {
		return nil, fmt.Errorf("connector_id must be a UUID")
	}
	name := in.Name
	if name == "" {
		name = "sandbox-" + in.Target + "-" + strings.ToLower(in.ConnectorID[:8])
	}
	if !dnsLabelRE.MatchString(name) {
		return nil, fmt.Errorf("name must be a DNS label: lowercase letters, digits and '-', 1-63 characters, starting and ending with a letter or digit")
	}
	if err := t.checkProtected("socket", name); err != nil {
		return nil, err
	}
	recording := tg.recording
	if in.RecordingEnabled != nil {
		if *in.RecordingEnabled && !tg.recording {
			return nil, fmt.Errorf("recording is not supported for target %s", in.Target)
		}
		recording = *in.RecordingEnabled
	}
	password := ""
	if tg.passwordEnv != "" {
		if password = t.getenv(tg.passwordEnv); password == "" {
			return nil, fmt.Errorf("sandbox password for target %s is not configured: set %s on the server", in.Target, tg.passwordEnv)
		}
	}
	body, err := buildSandboxSocket(in.Target, name, in.ConnectorID, password, recording)
	if err != nil {
		return nil, err
	}
	resp, err := t.api.Send(ctx, http.MethodPost, "/socket", body)
	if err != nil {
		return nil, scrubErr(err, []string{password})
	}
	socket := trimSocket(asMap(resp))
	socket["connector_id"] = in.ConnectorID
	return map[string]any{
		"socket": socket,
		"reminder": fmt.Sprintf("The tailnet ACL must grant access to svc:%s before anyone can connect to this socket.",
			name),
	}, nil
}

type deleteSandboxSocketInput struct {
	SocketIDOrName string `json:"socket_id_or_name" jsonschema:"socket UUID or name; must have been created by create_sandbox_socket"`
}

func (t *server) deleteSandboxSocket(ctx context.Context, in deleteSandboxSocketInput) (any, error) {
	if err := checkPathName("socket_id_or_name", in.SocketIDOrName); err != nil {
		return nil, err
	}
	resp, err := t.api.Get(ctx, "/socket/"+url.PathEscape(in.SocketIDOrName), nil)
	if err != nil {
		return nil, err
	}
	socket := asMap(resp)
	tags := asMap(socket["tags"])
	if tags[tagManagedByKey] != tagManagedByValue || tags[tagSandboxKey] != tagSandboxValue {
		return nil, fmt.Errorf("refusing to delete socket %q: it is not a sandbox socket (missing tags %s=%s and %s=%s)",
			in.SocketIDOrName, tagManagedByKey, tagManagedByValue, tagSandboxKey, tagSandboxValue)
	}
	id, _ := socket["socket_id"].(string)
	if !uuidRE.MatchString(id) {
		return nil, fmt.Errorf("API returned an unexpected socket id")
	}
	name, _ := socket["name"].(string)
	if name == "" {
		return nil, fmt.Errorf("API returned no name for this socket; refusing to delete it")
	}
	if err := t.checkProtected("socket", id, name); err != nil {
		return nil, err
	}
	if _, err := t.api.Send(ctx, http.MethodDelete, "/socket/"+id, nil); err != nil {
		return nil, err
	}
	return map[string]any{"deleted": true, "socket_id": id, "name": socket["name"]}, nil
}

// --- sessions ---

type killSessionInput struct {
	SocketID  string `json:"socket_id" jsonschema:"socket UUID the session belongs to"`
	SessionID string `json:"session_id" jsonschema:"session UUID"`
}

func (t *server) killSession(ctx context.Context, in killSessionInput) (any, error) {
	if !uuidRE.MatchString(in.SocketID) || !uuidRE.MatchString(in.SessionID) {
		return nil, fmt.Errorf("socket_id and session_id must be UUIDs")
	}
	resp, err := t.api.Send(ctx, http.MethodPut, sessionPath(in.SocketID, in.SessionID), map[string]any{"killed": true})
	if err != nil {
		return nil, err
	}
	return trimSession(asMap(resp)), nil
}
