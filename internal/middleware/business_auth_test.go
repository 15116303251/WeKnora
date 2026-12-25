package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Tencent/WeKnora/internal/businessrbac"
	"github.com/gin-gonic/gin"
)

func TestClassifyBusinessAction(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		method string
		path   string
		query  string
		action string
		rtype  string
		rid    string
	}{
		{http.MethodGet, "/api/v1/knowledge-bases", "", "KB_READ", "knowledge_base", "clinical"},
		{http.MethodGet, "/api/v1/knowledge-bases", "?domain=admin", "KB_READ", "knowledge_base", "admin"},
		{http.MethodPost, "/api/v1/knowledge-bases", "", "KB_MANAGE", "knowledge_base", ""},
		{http.MethodGet, "/api/v1/memory/items", "", "MEMORY_ACCESS", "memory", ""},
		{http.MethodGet, "/api/v1/mcp/tools/call", "?tool_code=pet.get_memory", "TOOL_CALL", "tool", "pet.get_memory"},
		{http.MethodPost, "/api/v1/skills/run", "", "SKILL_USE", "skill", "L0"},
		{http.MethodPut, "/api/v1/tenants/1", "", "WORKSPACE_MANAGE", "workspace", ""},
		{http.MethodGet, "/api/v1/auth/me", "", "WORKSPACE_ENTER", "workspace", ""},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path+tc.query, nil)
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = req
		c.Set(string(businessrbac.BusinessClaimsKey), &businessrbac.Claims{})
		got := classifyBusinessAction(c)
		if got.Action != tc.action || got.ResourceType != tc.rtype {
			t.Errorf("%s %s: got (%s,%s), want (%s,%s)", tc.method, tc.path,
				got.Action, got.ResourceType, tc.action, tc.rtype)
		}
		if tc.rid != "" && got.ResourceID != tc.rid {
			t.Errorf("%s %s: resourceId=%q, want %q", tc.method, tc.path, got.ResourceID, tc.rid)
		}
	}
}

func TestFirstNonEmpty(t *testing.T) {
	if got := firstNonEmpty("", "  ", "x", "y"); got != "x" {
		t.Fatalf("got %q", got)
	}
	if got := firstNonEmpty("", " "); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestBodyToolCode(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp/tools/call",
		strings.NewReader(`{"tool_code":"diagnosis.sign"}`))
	req.Header.Set("Content-Type", "application/json")
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = req
	if got := bodyToolCode(c); got != "diagnosis.sign" {
		t.Fatalf("got %q", got)
	}
}
