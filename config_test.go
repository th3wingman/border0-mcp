package main

import (
	"reflect"
	"testing"

	"github.com/th3wingman/border0-mcp/internal/tools"
)

func TestConfigFromEnv(t *testing.T) {
	c := configFromEnv(fakeEnv(nil))
	if c.EnableWrites || c.EnableDeletes || c.EnableIAM || !reflect.DeepEqual(c.ProtectedNames, tools.DefaultProtectedNames) {
		t.Errorf("defaults: %+v", c)
	}
	c = configFromEnv(fakeEnv(map[string]string{
		"BORDER0_MCP_ENABLE_WRITES": "1", "BORDER0_MCP_ENABLE_DELETES": "true", "BORDER0_MCP_ENABLE_IAM": "TRUE",
		"BORDER0_MCP_PROTECTED_NAMES": "a, b,,"}))
	if c.EnableWrites || !c.EnableDeletes || c.EnableIAM || !reflect.DeepEqual(c.ProtectedNames, []string{"a", "b"}) {
		t.Errorf("got %+v", c)
	}
}
