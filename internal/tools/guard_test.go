package tools

import (
	"testing"
	"time"
)

func TestCheckProtected(t *testing.T) {
	s := &server{cfg: Config{ProtectedNames: []string{"Border0-MCP", " id-1 "}}}
	for _, ids := range [][]string{{"border0-mcp"}, {"", "x", "ID-1"}} {
		if s.checkProtected("socket", ids...) == nil {
			t.Errorf("%v not protected", ids)
		}
	}
	if err := s.checkProtected("socket", "", "border0-mcp-2"); err != nil {
		t.Error(err)
	}
}

func TestConfirmName(t *testing.T) {
	if confirmName("socket", "a", "a") != nil || confirmName("socket", "a", "b") == nil || confirmName("socket", "", "") == nil {
		t.Error("confirmName wrong")
	}
}

func TestCheckReservedTags(t *testing.T) {
	tags := map[string]string{" managed_by": "border0-mcp "}
	if checkReservedTags(tags, nil) == nil {
		t.Error("marker accepted on a new socket")
	}
	if err := checkReservedTags(tags, map[string]any{"managed_by": "border0-mcp", "sandbox": "true"}); err != nil {
		t.Error(err)
	}
	if checkReservedTags(tags, map[string]any{"managed_by": "border0-mcp"}) == nil {
		t.Error("marker accepted on a socket that is not a sandbox")
	}
	if err := checkReservedTags(map[string]string{"managed_by": "terraform"}, nil); err != nil {
		t.Error(err)
	}
}

func TestCheckPathName(t *testing.T) {
	for _, n := range []string{"", " ", ".", "..", "a/b", "a%2Fb", "a?x=1", "a#b"} {
		if checkPathName("name", n) == nil {
			t.Errorf("%q accepted", n)
		}
	}
	if err := checkPathName("name", "my-socket_1.example"); err != nil {
		t.Error(err)
	}
}

func TestTokenExpiryUsesWholeSeconds(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 100, time.UTC)
	if _, err := tokenExpiry("2030-01-01T00:00:00.9Z", false, now); err == nil {
		t.Error("accepted an expiry that is not in the future once sent as seconds")
	}
	if _, err := tokenExpiry("2030-01-01T00:00:01Z", false, now); err != nil {
		t.Error(err)
	}
}
