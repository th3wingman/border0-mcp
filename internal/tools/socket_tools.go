package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/borderzero/border0-go/types/service"
	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/th3wingman/border0-mcp/internal/b0api"
	"github.com/th3wingman/border0-mcp/internal/redact"
)

// socketTypes are the socket types the Terraform provider supports, in the
// order they are listed to callers. vpn and aws_access are deliberately absent.
var socketTypes = []string{
	"ssh", "http", "database", "tls", "vnc", "rdp", "subnet_router", "exit_node",
	"snowflake", "elasticsearch", "kubernetes", "aws_s3",
}

const maxSocketDescription = 200

// socketBlock describes the upstream_configuration block of one socket type.
type socketBlock struct {
	key            string       // JSON key of the block inside service.Configuration
	typ            reflect.Type // SDK struct of the block
	example        string       // minimal valid block, JSON
	discriminators []discriminator
	references     []string
}

type discriminator struct {
	Field  string   `json:"field"`
	Values []string `json:"values"`
	Note   string   `json:"note,omitempty"`
}

const (
	refAws = "aws_credentials.aws_access_key_id, aws_secret_access_key and aws_profile accept a reference of the exact form " +
		"\"${from:...}\" (for example \"${from:aws:ssm:/path/to/param}\"); the SDK checks the pattern ^\\$\\{(from:).+\\}$. " +
		"aws_session_token is not format-checked."
	refUnchecked = "The SDK does not check the format of %s, so a reference string such as \"from:aws:ssm:/path\" passes validation; " +
		"whether the connector resolves it is not something the SDK defines."
)

var socketBlocks = map[string]socketBlock{
	"ssh": {
		key: "ssh_service_configuration", typ: reflect.TypeFor[service.SshServiceConfiguration](),
		example: `{"ssh_service_type":"standard","standard_ssh_service_configuration":{"hostname":"10.0.0.10","port":22,` +
			`"ssh_authentication_type":"border0_certificate","border0_certificate_auth_configuration":{"username_provider":"prompt_client"}}}`,
		discriminators: []discriminator{
			{Field: "ssh_service_type", Values: []string{service.SshServiceTypeStandard, service.SshServiceTypeAwsSsm,
				service.SshServiceTypeAwsEc2InstanceConnect, service.SshServiceTypeKubectlExec, service.SshServiceTypeDockerExec,
				service.SshServiceTypeConnectorBuiltIn},
				Note: "set exactly the matching *_ssh_service_configuration block"},
			{Field: "standard_ssh_service_configuration.ssh_authentication_type", Values: []string{
				service.StandardSshServiceAuthenticationTypeBorder0Certificate, service.StandardSshServiceAuthenticationTypePrivateKey,
				service.StandardSshServiceAuthenticationTypeUsernameAndPassword},
				Note: "empty means border0_certificate; set exactly the matching *_auth_configuration block"},
			{Field: "username_provider", Values: []string{service.UsernameProviderDefined, service.UsernameProviderPromptClient,
				service.UsernameProviderUseConnectorUser},
				Note: "empty means defined (username required). prompt_client: border0_certificate, aws_ec2ic and built-in only. " +
					"use_connector_user: built-in only. username_and_password and private_key: defined only"},
			{Field: "aws_ssm_ssh_service_configuration.ssm_target_type", Values: []string{service.SsmTargetTypeEc2, service.SsmTargetTypeEcs}},
			{Field: "kubectl_exec_ssh_service_configuration.kubectl_exec_target_type", Values: []string{
				service.KubectlExecTargetTypeStandard, service.KubectlExecTargetTypeAwsEks}},
		},
		references: []string{
			"private_key_auth_configuration.private_key: a value starting with \"from:\" (for example \"from:aws:ssm:/path\" or " +
				"\"from:file:/path/key.pem\") is accepted without PEM parsing; any other value must be a valid PEM or DER private key.",
			fmt.Sprintf(refUnchecked, "username_and_password_auth_configuration.password"),
			refAws,
		},
	},
	"http": {
		key: "http_service_configuration", typ: reflect.TypeFor[service.HttpServiceConfiguration](),
		example: `{"http_service_type":"standard","standard_http_service_configuration":{"hostname":"10.0.0.20","port":8080,` +
			`"scheme":"http","host_header":"app.internal"}}`,
		discriminators: []discriminator{
			{Field: "http_service_type", Values: []string{service.HttpServiceTypeStandard, service.HttpServiceTypeConnectorFileServer},
				Note: "standard uses standard_http_service_configuration (host_header required); connector_file_server uses fileserver_http_service_configuration"},
			{Field: "standard_http_service_configuration.scheme", Values: []string{"http", "https"}},
		},
		references: []string{"headers[].value is only checked for control characters; it has no reference syntax in the SDK."},
	},
	"database": {
		key: "database_service_configuration", typ: reflect.TypeFor[service.DatabaseServiceConfiguration](),
		example: `{"database_service_type":"standard","standard_database_service_configuration":{"hostname":"10.0.0.30","port":5432,` +
			`"protocol":"postgres","authentication_type":"username_and_password",` +
			`"username_and_password_auth_configuration":{"username":"app","password":"change-me"}}}`,
		discriminators: []discriminator{
			{Field: "database_service_type", Values: []string{service.DatabaseServiceTypeStandard, service.DatabaseServiceTypeAwsRds,
				service.DatabaseServiceTypeGcpCloudSql, service.DatabaseServiceTypeAzureSql, service.DatabaseServiceTypeAwsDocumentDB,
				service.DatabaseServiceTypeMongoDBAtlas},
				Note: "set exactly the matching *_database_service_configuration block"},
			{Field: "protocol", Values: []string{service.DatabaseProtocolMySql, service.DatabaseProtocolPostgres,
				service.DatabaseProtocolSqlserver, service.DatabaseProtocolCockroachDB, service.DatabaseProtocolMongoDB,
				service.DatabaseProtocolAerospike},
				Note: "aws_documentdb and mongodb_atlas: mongodb only. The socket's upstream_type is set to the protocol"},
			{Field: "authentication_type", Values: []string{service.DatabaseAuthenticationTypeUsernameAndPassword,
				service.DatabaseAuthenticationTypeTls, service.DatabaseAuthenticationTypeNoAuth, service.DatabaseAuthenticationTypeKerberos,
				service.DatabaseAuthenticationTypeSqlAuthentication, service.DatabaseAuthenticationTypeIam},
				Note: "standard mysql/postgres/cockroachdb: username_and_password or tls. standard mongodb/aerospike: also no_auth. " +
					"standard mssql: kerberos or sql_authentication. aws_rds, aws_documentdb, mongodb_atlas: username_and_password or iam. " +
					"gcp_cloudsql and azure_sql have no authentication_type: set exactly one of their auth blocks"},
		},
		references: []string{
			fmt.Sprintf(refUnchecked, "password fields and gcp_credentials_json"),
			refAws,
		},
	},
	"tls": {
		key: "tls_service_configuration", typ: reflect.TypeFor[service.TlsServiceConfiguration](),
		example: `{"tls_service_type":"standard","standard_tls_service_configuration":{"hostname":"10.0.0.40","port":443}}`,
		discriminators: []discriminator{
			{Field: "tls_service_type", Values: []string{service.TlsServiceTypeStandard, service.TlsServiceTypeVpn, service.TlsServiceTypeHttpProxy},
				Note: "set exactly the matching *_tls_service_configuration block"},
		},
		references: []string{"This type has no secret fields."},
	},
	"vnc": {
		key: "vnc_service_configuration", typ: reflect.TypeFor[service.VncServiceConfiguration](),
		example: `{"hostname":"10.0.0.50","port":5900,"password":"change1"}`,
		references: []string{"password is at most 8 characters (the SDK checks this), so references longer than that are rejected; " +
			"an empty password is allowed."},
	},
	"rdp": {
		key: "rdp_service_configuration", typ: reflect.TypeFor[service.RdpServiceConfiguration](),
		example:    `{"hostname":"10.0.0.60","port":3389}`,
		references: []string{"username and password are optional but must be given together (max 256 characters, no control characters). " + fmt.Sprintf(refUnchecked, "password")},
	},
	"subnet_router": {
		key: "subnet_router_service_configuration", typ: reflect.TypeFor[service.SubnetRouterServiceConfiguration](),
		example:    `{"ipv4_cidr_ranges":["10.0.0.0/24"],"ipv6_cidr_ranges":[],"dns_patterns":[]}`,
		references: []string{"This type has no secret fields."},
	},
	"exit_node": {
		key: "exit_node_service_configuration", typ: reflect.TypeFor[service.ExitNodeServiceConfiguration](),
		example:    `{}`,
		references: []string{"This type has no fields."},
	},
	"snowflake": {
		key: "snowflake_service_configuration", typ: reflect.TypeFor[service.SnowflakeServiceConfiguration](),
		example:    `{"account":"myorg-myaccount","username":"svc_user","password":"change-me"}`,
		references: []string{fmt.Sprintf(refUnchecked, "password")},
	},
	"elasticsearch": {
		key: "elasticsearch_service_configuration", typ: reflect.TypeFor[service.ElasticsearchServiceConfiguration](),
		example: `{"elasticsearch_service_type":"standard","standard_elasticsearch_service_configuration":{"hostname":"10.0.0.70","port":9200,` +
			`"protocol":"https","authentication_type":"basic","basic_auth_configuration":{"username":"elastic","password":"change-me"}}}`,
		discriminators: []discriminator{
			{Field: "elasticsearch_service_type", Values: []string{service.ElasticsearchServiceTypeStandard}},
			{Field: "standard_elasticsearch_service_configuration.protocol", Values: []string{"http", "https"}},
			{Field: "standard_elasticsearch_service_configuration.authentication_type", Values: []string{service.ElasticsearchAuthenticationTypeBasic}},
		},
		references: []string{fmt.Sprintf(refUnchecked, "basic_auth_configuration.password")},
	},
	"kubernetes": {
		key: "kubernetes_service_configuration", typ: reflect.TypeFor[service.KubernetesServiceConfiguration](),
		example: `{"kubernetes_service_type":"standard","standard_kubernetes_service_configuration":{"kubeconfig_path":"/home/border0/.kube/config"}}`,
		discriminators: []discriminator{
			{Field: "kubernetes_service_type", Values: []string{service.KubernetesServiceTypeStandard, service.KubernetesServiceTypeAwsEks},
				Note: "standard may omit its block (in-cluster defaults); aws_eks requires aws_eks_kubernetes_service_configuration"},
		},
		references: []string{
			"certificate_authority_data, client_certificate_data and client_key_data must be base64-encoded PEM (the SDK decodes them), so references are rejected there.",
			fmt.Sprintf(refUnchecked, "token"),
			refAws,
		},
	},
	"aws_s3": {
		key: "aws_s3_service_configuration", typ: reflect.TypeFor[service.AwsS3ServiceConfiguration](),
		example:    `{"bucket_allowlist":["my-bucket"]}`,
		references: []string{refAws},
	},
}

// configBlockKeys are all block keys of service.Configuration (every service
// type, including the ones this server refuses).
var configBlockKeys = func() map[string]bool {
	out := map[string]bool{}
	t := reflect.TypeFor[service.Configuration]()
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "service_type" {
			out[name] = true
		}
	}
	return out
}()

const upstreamConfigDesc = "upstream configuration object: {\"service_type\": <socket_type, optional>, \"<socket_type>_service_configuration\": {...}}. " +
	"Call get_socket_config_schema first for the exact fields, allowed values and an example."

func (t *server) registerSocketTools(s *mcp.Server) {
	if t.cfg.EnableWrites {
		add(s, "get_socket_config_schema", "Socket config schema",
			"Return the JSON schema, allowed discriminator values, a minimal valid example and secret-reference rules for the "+
				"upstream_configuration of one socket type ("+strings.Join(socketTypes, ", ")+"). "+
				"Call before create_socket or update_socket with an upstream_configuration.",
			t.getSocketConfigSchema)
		addWithAnnotations(s, "create_socket", "Create socket",
			"Create a Border0 socket of type "+strings.Join(socketTypes, ", ")+". "+
				"connector_ids and upstream_configuration go together (both or neither); get the upstream_configuration shape from get_socket_config_schema. "+
				"snowflake, subnet_router and exit_node are not available in Tailscale-managed organizations. "+
				"The tailnet ACL must grant svc:<name> before anyone can connect.",
			annotated(createAnnots, "Create socket"), t.createSocket)
		addWithAnnotations(s, "update_socket", "Update socket",
			"Change an existing socket. Omitted inputs keep their current value; tags replaces all tags ({} clears them); "+
				"upstream_configuration replaces the whole upstream configuration including credentials (see get_socket_config_schema). "+
				"connector_ids alone re-attaches the socket keeping its stored configuration. socket_type cannot change. "+
				"Renaming changes the svc:<name> ACL target and the socket's URLs.",
			annotated(updateAnnots, "Update socket"), t.updateSocket)
	}
	if t.cfg.EnableDeletes {
		addWithAnnotations(s, "delete_socket", "Delete socket",
			"Permanently delete a socket. confirm_name must repeat the socket's exact name. "+
				"Connector-managed sockets are refused: turn off the connector's built-in SSH service instead.",
			annotated(destroyAnnots, "Delete socket"), t.deleteSocket)
	}
}

// --- schema ---

type getSocketConfigSchemaInput struct {
	SocketType string `json:"socket_type" jsonschema:"one of ssh, http, database, tls, vnc, rdp, subnet_router, exit_node, snowflake, elasticsearch, kubernetes, aws_s3"`
}

func (t *server) getSocketConfigSchema(_ context.Context, in getSocketConfigSchemaInput) (any, error) {
	b, err := blockFor(in.SocketType)
	if err != nil {
		return nil, err
	}
	schema, err := blockSchemaJSON(b)
	if err != nil {
		return nil, err
	}
	example, err := exampleJSON(in.SocketType, b)
	if err != nil {
		return nil, err
	}
	discr := b.discriminators
	if discr == nil {
		discr = []discriminator{}
	}
	// schema and example are JSON text: as objects, the output redaction would
	// blank everything under keys such as "password".
	return map[string]any{
		"socket_type":    in.SocketType,
		"service_type":   in.SocketType,
		"block_key":      b.key,
		"service_types":  socketTypes,
		"schema":         schema,
		"example":        example,
		"discriminators": discr,
		"references":     b.references,
		"usage": "Pass upstream_configuration as {\"service_type\":\"" + in.SocketType + "\",\"" + b.key + "\":<object matching schema>}. " +
			"schema and example are JSON text. Unknown fields are rejected; the SDK validation is the final check.",
	}, nil
}

func blockFor(socketType string) (socketBlock, error) {
	b, ok := socketBlocks[socketType]
	if !ok {
		return socketBlock{}, fmt.Errorf("socket_type must be one of %s; got %q", strings.Join(socketTypes, ", "), socketType)
	}
	return b, nil
}

func blockSchemaJSON(b socketBlock) (string, error) {
	s, err := jsonschema.ForType(b.typ, nil)
	if err != nil {
		return "", fmt.Errorf("building schema: %w", err)
	}
	out, err := json.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("encoding schema: %w", err)
	}
	return string(out), nil
}

func exampleJSON(socketType string, b socketBlock) (string, error) {
	out, err := json.Marshal(map[string]any{"service_type": socketType, b.key: json.RawMessage(b.example)})
	if err != nil {
		return "", fmt.Errorf("encoding example: %w", err)
	}
	return string(out), nil
}

// --- upstream configuration decoding ---

var unknownFieldRE = regexp.MustCompile(`unknown field "([^"]*)"`)

// decodeUpstream turns the caller's upstream_configuration object into an SDK
// configuration for socketType: strict decoding, then Configuration.Validate.
// Errors name fields but never echo values the caller sent.
func decodeUpstream(socketType string, raw map[string]any) (*service.Configuration, error) {
	b, err := blockFor(socketType)
	if err != nil {
		return nil, err
	}
	in := maps.Clone(raw)
	if st, ok := in["service_type"]; ok {
		if s, _ := st.(string); s != socketType {
			return nil, fmt.Errorf("upstream_configuration.service_type must be %q (the socket_type) or omitted", socketType)
		}
	}
	in["service_type"] = socketType
	for k := range in {
		switch {
		case k == "service_type" || k == b.key:
		case configBlockKeys[k]:
			return nil, fmt.Errorf("upstream_configuration has a %s block, but a %s socket takes only %s", k, socketType, b.key)
		default:
			return nil, fmt.Errorf("upstream_configuration: unknown field %q (see get_socket_config_schema)", k)
		}
	}
	if _, ok := in[b.key]; !ok {
		return nil, fmt.Errorf("upstream_configuration needs a %s object (see get_socket_config_schema)", b.key)
	}
	if hasPlaceholder(in) {
		return nil, fmt.Errorf("upstream_configuration contains the placeholder %q copied from redacted output; give the real value or a reference", redact.Placeholder)
	}
	data, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("upstream_configuration could not be encoded")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg service.Configuration
	if err := dec.Decode(&cfg); err != nil {
		return nil, decodeError(err)
	}
	if err := safeValidate(cfg.Validate); err != nil {
		return nil, fmt.Errorf("invalid upstream_configuration: %s", scrub(err.Error(), secretsIn(raw)))
	}
	return &cfg, nil
}

// decodeError describes a JSON decoding error by field name and expected type only.
func decodeError(err error) error {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		field := te.Field
		if field == "" {
			field = "(value)"
		}
		return fmt.Errorf("upstream_configuration: field %s must be %s (see get_socket_config_schema)", field, jsonKind(te.Type))
	}
	if m := unknownFieldRE.FindStringSubmatch(err.Error()); m != nil {
		return fmt.Errorf("upstream_configuration: unknown field %q (see get_socket_config_schema)", m[1])
	}
	return fmt.Errorf("upstream_configuration does not match the SDK structure (see get_socket_config_schema)")
}

func jsonKind(t reflect.Type) string {
	if t == nil {
		return "a different type"
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.String:
		return "a string"
	case reflect.Bool:
		return "a boolean"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return fmt.Sprintf("an integer that fits %s", t.Kind())
	case reflect.Float32, reflect.Float64:
		return "a number"
	case reflect.Slice, reflect.Array:
		return "an array"
	case reflect.Map, reflect.Struct:
		return "an object"
	}
	return "a different type"
}

// safeValidate runs an SDK validator and turns a panic (for example a nil
// pointer the validator did not expect) into an error.
func safeValidate(validate func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("the configuration is incomplete (a required block is missing)")
		}
	}()
	return validate()
}

func hasPlaceholder(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for _, x := range t {
			if hasPlaceholder(x) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(t, hasPlaceholder)
	case string:
		return strings.Contains(t, redact.Placeholder)
	}
	return false
}

// secretsIn returns the string values in v that the output redaction would
// change, plus anything that looks like a URL with user info. Used to scrub error messages.
func secretsIn(v any) []string {
	var out []string
	collectSecrets(v, redact.Value(v), &out)
	return out
}

func collectSecrets(orig, red any, out *[]string) {
	switch o := orig.(type) {
	case map[string]any:
		r, _ := red.(map[string]any)
		for k, x := range o {
			collectSecrets(x, r[k], out)
		}
	case []any:
		r, _ := red.([]any)
		for i, x := range o {
			var ri any
			if i < len(r) {
				ri = r[i]
			}
			collectSecrets(x, ri, out)
		}
	case string:
		if o == "" {
			return
		}
		// The second condition catches URLs too malformed for the redaction pass.
		if red != o || strings.Contains(o, "//") && strings.Contains(o, "@") {
			*out = append(*out, o)
			*out = append(*out, urlPasswords(o)...)
		}
	}
}

// urlPasswords returns the password of a URL with user info, as written and
// decoded, so that errors quoting only the password are scrubbed too. Without a
// ":" the whole user info is treated as the secret (a token).
func urlPasswords(s string) []string {
	_, rest, ok := strings.Cut(s, "//")
	at := strings.LastIndex(rest, "@")
	if !ok || at < 0 {
		return nil
	}
	pw := rest[:at]
	if _, p, ok := strings.Cut(pw, ":"); ok {
		pw = p
	}
	out := []string{pw}
	if dec, err := url.PathUnescape(pw); err == nil && dec != pw {
		out = append(out, dec)
	}
	return out
}

// scrub removes secrets from msg, longest first so that a secret contained in
// another one does not leave the rest of it behind. The whole message is
// withheld when a secret is too short to replace safely, or when the message is
// about a URL with credentials: URL errors quote fragments of the URL.
func scrub(msg string, secrets []string) string {
	const withheld = "a value was rejected (details withheld because they contain a secret)"
	secrets = slices.Clone(secrets)
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if strings.Contains(s, "//") && strings.Contains(msg, "URL") {
			return withheld
		}
		quoted := strings.Trim(strconv.Quote(s), `"`) // how %q prints it
		if !strings.Contains(msg, s) && !strings.Contains(msg, quoted) {
			continue
		}
		if len(s) < 4 {
			return withheld
		}
		msg = strings.ReplaceAll(strings.ReplaceAll(msg, s, redact.Placeholder), quoted, redact.Placeholder)
	}
	return msg
}

// scrubErr scrubs an API error message; other errors pass unchanged.
func scrubErr(err error, secrets []string) error {
	var ae *b0api.Error
	if err == nil || len(secrets) == 0 || !errors.As(err, &ae) {
		return err
	}
	return &b0api.Error{Status: ae.Status, Message: scrub(ae.Message, secrets)}
}

// noTailscaleService lists the types Border0 has no Tailscale service for.
var noTailscaleService = map[string]bool{"snowflake": true, "subnet_router": true, "exit_node": true}

// serverErrorHint explains an HTTP 500, for which the API gives no reason.
func serverErrorHint(err error, hint string) error {
	var ae *b0api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusInternalServerError {
		return fmt.Errorf("%w (likely cause: %s)", err, hint)
	}
	return err
}

// upstreamType is the socket's upstream_type for a configuration.
func upstreamType(socketType string, cfg *service.Configuration) string {
	switch socketType {
	case "http", "ssh", "tls", "vnc", "rdp":
		return socketType
	case "database":
		if p := databaseProtocol(cfg); p != "" {
			return p
		}
		return service.DatabaseProtocolMySql
	}
	return ""
}

func databaseProtocol(cfg *service.Configuration) string {
	if cfg == nil || cfg.DatabaseServiceConfiguration == nil {
		return ""
	}
	d := cfg.DatabaseServiceConfiguration
	switch {
	case d.Standard != nil:
		return d.Standard.DatabaseProtocol
	case d.AwsRds != nil:
		return d.AwsRds.DatabaseProtocol
	case d.GcpCloudSql != nil:
		return d.GcpCloudSql.DatabaseProtocol
	case d.AzureSql != nil:
		return d.AzureSql.DatabaseProtocol
	case d.AwsDocumentDB != nil:
		return d.AwsDocumentDB.DatabaseProtocol
	case d.MongoDBAtlas != nil:
		return d.MongoDBAtlas.DatabaseProtocol
	}
	return ""
}

// httpHostname is upstream_http_hostname for a standard HTTP configuration.
func httpHostname(cfg *service.Configuration) string {
	if cfg == nil || cfg.HttpServiceConfiguration == nil || cfg.HttpServiceConfiguration.StandardHttpServiceConfiguration == nil {
		return ""
	}
	s := cfg.HttpServiceConfiguration.StandardHttpServiceConfiguration
	if s.HostHeader != "" {
		return s.HostHeader
	}
	return s.Hostname
}

func validateConnectorIDs(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, fmt.Errorf("connector_ids must list at least one connector UUID")
	}
	out := []string{}
	for _, id := range ids {
		if !uuidRE.MatchString(id) {
			return nil, fmt.Errorf("connector_ids must be UUIDs")
		}
		id = strings.ToLower(id)
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out, nil
}

func validateDescription(d string) error {
	if utf8.RuneCountInString(d) > maxSocketDescription {
		return fmt.Errorf("description is longer than %d characters", maxSocketDescription)
	}
	return nil
}

func svcReminder(name string) string {
	return fmt.Sprintf("The tailnet ACL must grant access to svc:%s before anyone can connect to this socket.", name)
}

// --- create ---

type createSocketInput struct {
	Name                  string            `json:"name" jsonschema:"socket name: DNS label (lowercase letters, digits, '-', 1-63 characters)"`
	SocketType            string            `json:"socket_type" jsonschema:"one of ssh, http, database, tls, vnc, rdp, subnet_router, exit_node, snowflake, elasticsearch, kubernetes, aws_s3"`
	DisplayName           string            `json:"display_name,omitempty" jsonschema:"human-friendly name"`
	Description           string            `json:"description,omitempty" jsonschema:"description, at most 200 characters"`
	RecordingEnabled      bool              `json:"recording_enabled,omitempty" jsonschema:"record sessions (default false)"`
	Tags                  map[string]string `json:"tags,omitempty" jsonschema:"tags as key/value pairs"`
	ConnectorIDs          []string          `json:"connector_ids,omitempty" jsonschema:"UUIDs of the connectors that serve the socket; required together with upstream_configuration"`
	UpstreamConfiguration map[string]any    `json:"upstream_configuration,omitempty" jsonschema:"upstream configuration object; get its shape from get_socket_config_schema"`
}

// socketCreateBody is the POST /socket request body.
type socketCreateBody struct {
	Name                  string                 `json:"name"`
	SocketType            string                 `json:"socket_type"`
	DisplayName           string                 `json:"display_name,omitempty"`
	Description           string                 `json:"description,omitempty"`
	UpstreamType          string                 `json:"upstream_type,omitempty"`
	UpstreamHTTPHostname  string                 `json:"upstream_http_hostname,omitempty"`
	RecordingEnabled      bool                   `json:"recording_enabled"`
	Tags                  map[string]string      `json:"tags,omitempty"`
	ConnectorIDs          []string               `json:"connector_ids,omitempty"`
	UpstreamConfiguration *service.Configuration `json:"upstream_configuration,omitempty"`
}

func (t *server) createSocket(ctx context.Context, in createSocketInput) (any, error) {
	if !dnsLabelRE.MatchString(in.Name) {
		return nil, fmt.Errorf("name must be a DNS label: lowercase letters, digits and '-', 1-63 characters, starting and ending with a letter or digit")
	}
	if _, err := blockFor(in.SocketType); err != nil {
		return nil, err
	}
	if err := t.checkProtected("socket", in.Name); err != nil {
		return nil, err
	}
	if err := validateDescription(in.Description); err != nil {
		return nil, err
	}
	if err := checkReservedTags(in.Tags, nil); err != nil {
		return nil, err
	}
	if (len(in.ConnectorIDs) == 0) != (in.UpstreamConfiguration == nil) {
		return nil, fmt.Errorf("connector_ids and upstream_configuration must be given together, or both omitted")
	}
	body := &socketCreateBody{
		Name:             in.Name,
		SocketType:       in.SocketType,
		DisplayName:      in.DisplayName,
		Description:      in.Description,
		RecordingEnabled: in.RecordingEnabled,
		Tags:             in.Tags,
		UpstreamType:     upstreamType(in.SocketType, nil),
	}
	var secrets []string
	if in.UpstreamConfiguration != nil {
		ids, err := validateConnectorIDs(in.ConnectorIDs)
		if err != nil {
			return nil, err
		}
		cfg, err := decodeUpstream(in.SocketType, in.UpstreamConfiguration)
		if err != nil {
			return nil, err
		}
		secrets = secretsIn(in.UpstreamConfiguration)
		body.ConnectorIDs = ids
		body.UpstreamConfiguration = cfg
		body.UpstreamType = upstreamType(in.SocketType, cfg)
		body.UpstreamHTTPHostname = httpHostname(cfg)
	}
	resp, err := t.api.Send(ctx, http.MethodPost, "/socket", body)
	if err != nil {
		err = scrubErr(err, secrets)
		if noTailscaleService[in.SocketType] {
			err = serverErrorHint(err, "Border0 cannot create "+in.SocketType+" sockets in Tailscale-managed organizations and answers with this error; retrying will not help")
		}
		return nil, err
	}
	return map[string]any{"socket": trimSocket(asMap(resp)), "reminder": svcReminder(in.Name)}, nil
}

// --- update ---

type updateSocketInput struct {
	SocketIDOrName        string            `json:"socket_id_or_name" jsonschema:"socket UUID or exact name"`
	SocketType            string            `json:"socket_type,omitempty" jsonschema:"optional; must equal the socket's current type (it cannot change)"`
	Name                  string            `json:"name,omitempty" jsonschema:"new name (DNS label). Renaming changes the svc:<name> ACL target and URLs"`
	DisplayName           *string           `json:"display_name,omitempty" jsonschema:"new display name; empty string clears it"`
	Description           *string           `json:"description,omitempty" jsonschema:"new description (1-200 characters; it cannot be cleared)"`
	RecordingEnabled      *bool             `json:"recording_enabled,omitempty" jsonschema:"turn session recording on or off"`
	Tags                  map[string]string `json:"tags,omitempty" jsonschema:"replaces all tags; {} removes every tag"`
	ConnectorIDs          []string          `json:"connector_ids,omitempty" jsonschema:"replaces the set of connector UUIDs"`
	UpstreamConfiguration map[string]any    `json:"upstream_configuration,omitempty" jsonschema:"replaces the whole upstream configuration, credentials included; get its shape from get_socket_config_schema"`
}

// socketUpdateBody is the PUT /socket/{id} body. PUT is not a partial update:
// fields without omitempty are always sent because the API clears them when
// they are missing.
type socketUpdateBody struct {
	Name                  string            `json:"name"`
	SocketType            string            `json:"socket_type"`
	DisplayName           string            `json:"display_name"`
	Description           string            `json:"description"`
	Tags                  map[string]string `json:"tags"`
	CustomDomains         any               `json:"custom_domains,omitempty"`
	EmailAllowedAddresses any               `json:"cloud_authentication_email_allowed_addressses,omitempty"`
	EmailAllowedDomains   any               `json:"cloud_authentication_email_allowed_domains,omitempty"`
	UpstreamUsername      *string           `json:"upstream_username,omitempty"`
	UpstreamPassword      *string           `json:"upstream_password,omitempty"`
	RecordingEnabled      *bool             `json:"recording_enabled,omitempty"`
	UpstreamType          *string           `json:"upstream_type,omitempty"`
	UpstreamHTTPHostname  *string           `json:"upstream_http_hostname,omitempty"`
	ConnectorIDs          *[]string         `json:"connector_ids,omitempty"`
	UpstreamConfiguration any               `json:"upstream_configuration,omitempty"`
}

func optString(m map[string]any, key string) *string {
	s, ok := m[key].(string)
	if !ok {
		return nil
	}
	return &s
}

func stringTags(v any) map[string]string {
	out := map[string]string{}
	for k, x := range asMap(v) {
		if s, ok := x.(string); ok {
			out[k] = s
		} else {
			out[k] = fmt.Sprint(x)
		}
	}
	return out
}

func socketConnectorIDs(socket map[string]any) []string {
	ids := []string{}
	for _, c := range asList(socket["connectors"]) {
		if id, _ := asMap(c)["connector_id"].(string); id != "" {
			ids = append(ids, strings.ToLower(id))
		}
	}
	return ids
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

func (t *server) updateSocket(ctx context.Context, in updateSocketInput) (any, error) {
	if err := checkPathName("socket_id_or_name", in.SocketIDOrName); err != nil {
		return nil, err
	}
	resp, err := t.api.Get(ctx, "/socket/"+url.PathEscape(in.SocketIDOrName), nil)
	if err != nil {
		return nil, err
	}
	socket := asMap(resp)
	id, _ := socket["socket_id"].(string)
	if !uuidRE.MatchString(id) {
		return nil, fmt.Errorf("API returned an unexpected socket id")
	}
	name, _ := socket["name"].(string)
	if name == "" {
		return nil, fmt.Errorf("API returned no name for this socket; refusing to change it")
	}
	if err := t.checkProtected("socket", id, name); err != nil {
		return nil, err
	}
	stype, _ := socket["socket_type"].(string)
	if in.SocketType != "" && in.SocketType != stype {
		return nil, fmt.Errorf("socket_type cannot change: this socket is %q; create a new socket instead", stype)
	}
	if _, ok := socketBlocks[stype]; !ok {
		return nil, fmt.Errorf("update_socket supports socket types %s; this socket is %q", strings.Join(socketTypes, ", "), stype)
	}
	managed, _ := socket["connector_managed"].(bool)
	curDisplay, _ := socket["display_name"].(string)
	curDesc, _ := socket["description"].(string)
	curTags := stringTags(socket["tags"])
	curConns := socketConnectorIDs(socket)

	var changed []string
	body := &socketUpdateBody{
		Name:                  name,
		SocketType:            stype,
		DisplayName:           curDisplay,
		Description:           curDesc,
		Tags:                  curTags,
		CustomDomains:         socket["custom_domains"],
		EmailAllowedAddresses: socket["cloud_authentication_email_allowed_addressses"],
		EmailAllowedDomains:   socket["cloud_authentication_email_allowed_domains"],
		UpstreamUsername:      optString(socket, "upstream_username"),
		UpstreamPassword:      optString(socket, "upstream_password"),
	}
	var warning string
	if in.Name != "" && in.Name != name {
		if !dnsLabelRE.MatchString(in.Name) {
			return nil, fmt.Errorf("name must be a DNS label: lowercase letters, digits and '-', 1-63 characters, starting and ending with a letter or digit")
		}
		if err := t.checkProtected("socket", in.Name); err != nil {
			return nil, err
		}
		body.Name = in.Name
		changed = append(changed, "name")
		warning = fmt.Sprintf("Renamed from %s to %s: ACL grants for svc:%s no longer apply (grant svc:%s), and the socket's URLs and DNS name change.",
			name, in.Name, name, in.Name)
	}
	if in.DisplayName != nil && *in.DisplayName != curDisplay {
		body.DisplayName = *in.DisplayName
		changed = append(changed, "display_name")
	}
	if in.Description != nil {
		if *in.Description == "" {
			return nil, fmt.Errorf("description cannot be cleared: the API ignores an empty description")
		}
		if err := validateDescription(*in.Description); err != nil {
			return nil, err
		}
		if *in.Description != curDesc {
			body.Description = *in.Description
			changed = append(changed, "description")
		}
	}
	if in.Tags != nil {
		if err := checkReservedTags(in.Tags, asMap(socket["tags"])); err != nil {
			return nil, err
		}
		if !maps.Equal(in.Tags, curTags) {
			body.Tags = in.Tags
			changed = append(changed, "tags")
		}
	}
	if in.RecordingEnabled != nil {
		if cur, ok := socket["recording_enabled"].(bool); !ok || cur != *in.RecordingEnabled {
			body.RecordingEnabled = in.RecordingEnabled
			changed = append(changed, "recording_enabled")
		}
	}
	newConns := curConns
	connsChanged := false
	if managed {
		// The API refuses any update of a managed socket that does not repeat its connectors.
		body.ConnectorIDs = &curConns
	}
	if in.ConnectorIDs != nil {
		ids, err := validateConnectorIDs(in.ConnectorIDs)
		if err != nil {
			return nil, err
		}
		if !sameSet(ids, curConns) {
			if managed {
				return nil, fmt.Errorf("socket %q is connector-managed (built-in SSH): its connectors cannot change", name)
			}
			newConns, connsChanged = ids, true
			changed = append(changed, "connector_ids")
		}
	}
	var secrets []string
	legacyCleared := false
	switch {
	case in.UpstreamConfiguration != nil:
		cfg, err := decodeUpstream(stype, in.UpstreamConfiguration)
		if err != nil {
			return nil, err
		}
		if managed && (cfg.SshServiceConfiguration == nil || cfg.SshServiceConfiguration.SshServiceType != service.SshServiceTypeConnectorBuiltIn) {
			return nil, fmt.Errorf("socket %q is connector-managed: its upstream can only be ssh_service_type %s; use update_connector to manage it",
				name, service.SshServiceTypeConnectorBuiltIn)
		}
		secrets = secretsIn(in.UpstreamConfiguration)
		body.UpstreamConfiguration = cfg
		body.ConnectorIDs = &newConns
		// Never pair the credentials stored in the legacy fields with a new
		// upstream. Omitting the fields makes the API clear them.
		for _, p := range []*string{body.UpstreamUsername, body.UpstreamPassword} {
			legacyCleared = legacyCleared || p != nil && *p != ""
		}
		if body.UpstreamPassword != nil {
			secrets = append(secrets, *body.UpstreamPassword)
		}
		body.UpstreamUsername, body.UpstreamPassword = nil, nil
		if ut := upstreamType(stype, cfg); ut != "" {
			body.UpstreamType = &ut
		}
		if h := httpHostname(cfg); h != "" {
			body.UpstreamHTTPHostname = &h
		}
		changed = append(changed, "upstream_configuration")
	case connsChanged || body.Name != name:
		// Send the stored configuration back untouched. The API ignores
		// connector_ids without one, and a rename without one fails in
		// Tailscale-managed organizations (Tailscale rejects an annotation the
		// API adds only in that case).
		stored, err := t.storedUpstreamConfig(ctx, id)
		if err != nil {
			if connsChanged {
				return nil, err
			}
			break // e.g. a socket without a configuration: try the plain rename
		}
		secrets = secretsIn(stored)
		body.UpstreamConfiguration = stored
		body.ConnectorIDs = &newConns
	}
	if len(changed) == 0 {
		return nil, fmt.Errorf("nothing to change: every given value equals the socket's current value (or no change was given)")
	}
	if body.UpstreamPassword != nil {
		secrets = append(secrets, *body.UpstreamPassword)
	}
	putResp, err := t.api.Send(ctx, http.MethodPut, "/socket/"+id, body)
	if err != nil {
		err = scrubErr(err, secrets)
		if body.Name != name {
			err = serverErrorHint(err, "renaming also renames the socket's Tailscale service, and Border0 reports a failure there like this; "+
				"check the socket with get_socket. Other changes work without the rename")
		}
		return nil, err
	}
	out := map[string]any{"updated": true, "changed": changed}
	if rb, err := t.api.Get(ctx, "/socket/"+id, nil); err == nil {
		out["socket"] = trimSocket(asMap(rb))
	} else {
		out["socket"] = trimSocket(asMap(putResp))
		out["read_back_error"] = scrubErr(err, secrets).Error()
	}
	if legacyCleared {
		out["note"] = "The upstream username and password stored in the socket's legacy fields were cleared; only the new upstream_configuration applies."
	}
	if warning != "" {
		out["warning"] = warning
		out["reminder"] = svcReminder(body.Name)
	}
	return out, nil
}

// storedUpstreamConfig reads the socket's stored upstream configuration. Errors
// never include the configuration.
func (t *server) storedUpstreamConfig(ctx context.Context, id string) (map[string]any, error) {
	const prefix = "connector_ids cannot change without an upstream_configuration in the same request, and the stored one"
	resp, err := t.api.Get(ctx, "/socket/"+id+"/upstream_configurations", nil)
	if err != nil {
		var ae *b0api.Error
		if errors.As(err, &ae) {
			if ae.Status == http.StatusNotFound {
				return nil, fmt.Errorf("%s does not exist; pass upstream_configuration too. Nothing was changed", prefix)
			}
			return nil, fmt.Errorf("%s could not be read (HTTP %d); nothing was changed", prefix, ae.Status)
		}
		return nil, fmt.Errorf("%s could not be read; nothing was changed", prefix)
	}
	list := asList(asMap(resp)["list"])
	if len(list) != 1 {
		return nil, fmt.Errorf("%s was not found as exactly one entry; pass upstream_configuration too. Nothing was changed", prefix)
	}
	cfg := asMap(asMap(list[0])["config"])
	if cfg == nil {
		return nil, fmt.Errorf("%s has an unexpected shape; pass upstream_configuration too. Nothing was changed", prefix)
	}
	return cfg, nil
}

// --- delete ---

type deleteSocketInput struct {
	SocketIDOrName string `json:"socket_id_or_name" jsonschema:"socket UUID or exact name"`
	ConfirmName    string `json:"confirm_name" jsonschema:"the socket's exact name, repeated to confirm the delete"`
}

func (t *server) deleteSocket(ctx context.Context, in deleteSocketInput) (any, error) {
	if err := checkPathName("socket_id_or_name", in.SocketIDOrName); err != nil {
		return nil, err
	}
	resp, err := t.api.Get(ctx, "/socket/"+url.PathEscape(in.SocketIDOrName), nil)
	if err != nil {
		return nil, err
	}
	socket := asMap(resp)
	id, _ := socket["socket_id"].(string)
	if !uuidRE.MatchString(id) {
		return nil, fmt.Errorf("API returned an unexpected socket id")
	}
	name, _ := socket["name"].(string)
	if err := t.checkProtected("socket", id, name); err != nil {
		return nil, err
	}
	if err := confirmName("socket", in.ConfirmName, name); err != nil {
		return nil, err
	}
	if managed, _ := socket["connector_managed"].(bool); managed {
		return nil, fmt.Errorf("socket %q is the connector's built-in SSH socket: disable built_in_ssh_service_enabled with update_connector instead", name)
	}
	if _, err := t.api.Send(ctx, http.MethodDelete, "/socket/"+id, nil); err != nil {
		return nil, err
	}
	return map[string]any{"deleted": true, "socket_id": id, "name": name}, nil
}
