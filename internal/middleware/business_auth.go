package middleware

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Tencent/WeKnora/internal/businessrbac"
	"github.com/Tencent/WeKnora/internal/logger"
	"github.com/Tencent/WeKnora/internal/types"
	"github.com/gin-gonic/gin"
)

// authenticateBusinessJWTUser implements W1 / W3 / W4 for a verified business
// JWT. Unlike native WeKnora JWTs, identity comes exclusively from the
// business JWT claims, and the workspace is resolved 1:1 from
// tenants.external_tenant_id (never from X-Tenant-ID or membership).
func authenticateBusinessJWTUser(
	c *gin.Context,
	rawJWT string,
	claims *businessrbac.Claims,
) bool {
	ctx := c.Request.Context()
	store := businessrbac.MappingStore()
	if store == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Unauthorized: identity mapping unavailable"})
		c.Abort()
		return false
	}

	// W3 / B2 fix: client-supplied X-Tenant-ID is never honoured.
	if tenantHeader := c.GetHeader("X-Tenant-ID"); tenantHeader != "" {
		logger.Warnf(ctx, "[business-rbac] X-Tenant-ID rejected (B2): user=%s header=%q",
			businessrbac.ExternalUserID(claims.UserID), tenantHeader)
		c.JSON(http.StatusForbidden, gin.H{"error": "Forbidden: X-Tenant-ID override is disabled"})
		c.Abort()
		return false
	}

	user, err := store.GetUserByExternalID(ctx, businessrbac.ExternalUserID(claims.UserID))
	if err != nil || user == nil {
		logger.Warnf(ctx, "[business-rbac] external_user_id=%s unmapped: err=%v",
			businessrbac.ExternalUserID(claims.UserID), err)
		c.JSON(http.StatusForbidden, gin.H{"error": "Forbidden: business user mapping missing"})
		c.Abort()
		return false
	}
	if !user.IsActive {
		logger.Warnf(ctx, "[business-rbac] user=%s disabled", user.ID)
		c.JSON(http.StatusForbidden, gin.H{"error": "Forbidden: business user disabled"})
		c.Abort()
		return false
	}

	workspace, err := store.GetTenantByExternalID(ctx, uint64(claims.TenantID))
	if err != nil || workspace == nil {
		logger.Warnf(ctx, "[business-rbac] external_tenant_id=%d unmapped: err=%v", claims.TenantID, err)
		c.JSON(http.StatusForbidden, gin.H{"error": "Forbidden: workspace mapping missing"})
		c.Abort()
		return false
	}
	if !strings.EqualFold(workspace.Status, "active") {
		logger.Warnf(ctx, "[business-rbac] workspace=%d status=%s inactive", workspace.ID, workspace.Status)
		c.JSON(http.StatusForbidden, gin.H{"error": "Forbidden: workspace inactive"})
		c.Abort()
		return false
	}

	// Bind raw JWT and claims for the W5 authorize callback. They are stored on
	// the gin context only and never forwarded as client-controlled identity.
	c.Set(string(businessrbac.RawJWTKey), rawJWT)
	c.Set(string(businessrbac.BusinessClaimsKey), claims)

	// WeKnora's own owner/member role ladder is no longer the permission truth
	// source; business RBAC is enforced on every action by BusinessAuthorize.
	// Admin role is attached only so existing route guards do not reject the
	// business session before the authoritative callback runs.
	applyAuthSession(c, authSession{
		User:        user,
		Principal:   types.Principal{Type: types.PrincipalWebUser, ID: user.ID},
		TenantID:    workspace.ID,
		Tenant:      workspace,
		Role:        types.TenantRoleAdmin,
		SystemAdmin: false,
	})
	return true
}

// BusinessAuthorize implements W5: every authenticated business-JWT request
// is authorised by POST /api/ai/internal/authorize. Any unreachable /
// timeout / non-ALLOW response is DENY (fail-closed) and logged for the
// known rejection-audit gap (design 4.8).
func BusinessAuthorize() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !businessrbac.Enabled() || isNoAuthAPI(c.Request.URL.Path, c.Request.Method) {
			c.Next()
			return
		}
		// Platform-level management keys (POST /api/v1/system/admin/api-keys)
		// are an operations channel for bootstrap model configuration only.
		// They carry no business identity and are bounded by their own
		// capabilities, so they bypass the business-JWT callback.
		if scope, ok := types.TenantAPIKeyScopeFromContext(c.Request.Context()); ok && scope.IsPlatform() {
			c.Next()
			return
		}
		rawJWT, _ := c.Get(string(businessrbac.RawJWTKey))
		raw, _ := rawJWT.(string)
		if raw == "" {
			// Not a business-JWT session (e.g. native token in a migration
			// window). Business RBAC mode must not leave an unauthorised path.
			logger.Warnf(c.Request.Context(), "[business-rbac] no business JWT on %s, fail-closed", c.Request.URL.Path)
			c.JSON(http.StatusForbidden, gin.H{"error": "Forbidden: business JWT required"})
			c.Abort()
			return
		}
		req := classifyBusinessAction(c)
		decision, err := businessrbac.Authorize(c.Request.Context(), raw, req)
		if err != nil || decision == nil || decision.Decision != "ALLOW" {
			reason := "authorize failed closed"
			if decision != nil && decision.Reason != "" {
				reason = decision.Reason
			}
			if err != nil {
				reason += ": " + err.Error()
			}
			logger.Warnf(c.Request.Context(),
				"[business-rbac] DENY action=%s resource=%s path=%s reason=%s",
				req.Action, req.ResourceID, c.Request.URL.Path, reason)
			c.JSON(http.StatusForbidden, gin.H{"error": "Forbidden: " + reason})
			c.Abort()
			return
		}
		c.Set(string(businessrbac.ScopeFilterKey), decision.ScopeFilter)
		c.Set(string(businessrbac.ApprovalRoutedKey), decision.ApprovalRouted)
		logger.Infof(c.Request.Context(), "[business-rbac] ALLOW action=%s resource=%s path=%s approvalRouted=%v",
			req.Action, req.ResourceID, c.Request.URL.Path, decision.ApprovalRouted)
		c.Next()
	}
}

// classifyBusinessAction maps a WeKnora HTTP request onto the 4.2 action
// seven-enum contract. The business system makes the final decision; this
// function only labels the attempted action and supplies resource context.
func classifyBusinessAction(c *gin.Context) businessrbac.AuthorizeRequest {
	path := c.Request.URL.Path
	method := c.Request.Method
	cfg := businessrbac.Config()
	defaultKB := "clinical"
	if cfg != nil && cfg.DefaultKBDomain != "" {
		defaultKB = cfg.DefaultKBDomain
	}

	ctx := map[string]interface{}{}
	if claims, ok := c.Get(string(businessrbac.BusinessClaimsKey)); ok {
		if cl, ok := claims.(*businessrbac.Claims); ok && cl != nil && cl.BranchID != nil {
			ctx["branchId"] = *cl.BranchID
		}
	}
	if v := c.Query("petId"); v != "" {
		ctx["petId"] = v
	}
	if v := c.Param("sessionId"); v != "" {
		ctx["sessionId"] = v
	}
	callerSubjectID := ""
	if u, ok := c.Get(string(types.UserIDContextKey)); ok {
		callerSubjectID, _ = u.(string)
	}

	req := businessrbac.AuthorizeRequest{Context: ctx}
	switch {
	case strings.HasPrefix(path, "/api/v1/memory"):
		req.Action = "MEMORY_ACCESS"
		req.ResourceType = "memory"
		target := c.Query("subjectId")
		if target == "" {
			target = c.Param("subjectId")
		}
		if target == "" {
			target = callerSubjectID
		}
		req.ResourceID = target
		ctx["subjectId"] = target
		ctx["callerSubjectId"] = callerSubjectID

	case strings.HasPrefix(path, "/api/v1/mcp") || strings.HasPrefix(path, "/api/v1/tools"):
		req.Action = "TOOL_CALL"
		req.ResourceType = "tool"
		req.ResourceID = firstNonEmpty(c.Query("tool_code"), c.Query("toolCode"),
			c.Param("toolCode"), bodyToolCode(c))

	case strings.HasPrefix(path, "/api/v1/knowledge-bases") || strings.HasPrefix(path, "/api/v1/knowledge"):
		req.ResourceType = "knowledge_base"
		if method == http.MethodGet || method == http.MethodHead {
			req.Action = "KB_READ"
			req.ResourceID = firstNonEmpty(c.Query("domain"), c.Param("domain"), defaultKB)
		} else {
			req.Action = "KB_MANAGE"
		}

	case strings.HasPrefix(path, "/api/v1/skills") || strings.HasPrefix(path, "/api/v1/agents"):
		if method == http.MethodGet || method == http.MethodHead {
			req.Action = "WORKSPACE_ENTER"
			req.ResourceType = "workspace"
		} else {
			req.Action = "SKILL_USE"
			req.ResourceType = "skill"
			req.ResourceID = firstNonEmpty(c.Query("level"), c.Param("level"), bodyField(c, "level"), "L0")
		}

	case strings.HasPrefix(path, "/api/v1/tenants") || strings.HasPrefix(path, "/api/v1/audit-log"):
		if method == http.MethodGet || method == http.MethodHead {
			req.Action = "WORKSPACE_ENTER"
			req.ResourceType = "workspace"
		} else {
			req.Action = "WORKSPACE_MANAGE"
			req.ResourceType = "workspace"
		}

	default:
		req.Action = "WORKSPACE_ENTER"
		req.ResourceType = "workspace"
	}
	return req
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func bodyField(c *gin.Context, key string) string {
	if c.Request.Body == nil || c.Request.ContentLength == 0 {
		return ""
	}
	var body map[string]interface{}
	if err := json.NewDecoder(c.Request.Body).Decode(&body); err != nil {
		return ""
	}
	if body == nil {
		return ""
	}
	if v, ok := body[key]; ok && v != nil {
		return strings.TrimSpace(jsonString(v))
	}
	return ""
}

func bodyToolCode(c *gin.Context) string {
	return firstNonEmpty(bodyField(c, "tool_code"), bodyField(c, "toolCode"))
}

func jsonString(v interface{}) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(
			strings.TrimSuffix(jsonNumber(x), ".0")), ".0"))
	case json.Number:
		return x.String()
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func jsonNumber(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}
