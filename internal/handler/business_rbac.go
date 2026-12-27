package handler

import (
	"crypto/subtle"
	"net/http"
	"strconv"
	"strings"

	"github.com/Tencent/WeKnora/internal/businessrbac"
	"github.com/gin-gonic/gin"
)

// BusinessSyncRequest is the S3正向同步 payload sent by the business system.
// It carries no business identity trust: the independent X-Internal-Key only
// authorises writing technical mapping rows.
type BusinessSyncRequest struct {
	Type             string `json:"type"` // "user" | "tenant"
	ExternalUserID   string `json:"externalUserId"`
	ExternalTenantID int64  `json:"externalTenantId"`
	Username         string `json:"username"`
	Name             string `json:"name"`
	// WorkspaceRole is a UI hint from the business system ("admin" grants
	// management controls in the WeKnora frontend). It never grants real
	// permissions: actions stay behind the /authorize callback.
	WorkspaceRole string `json:"workspaceRole"`
	Active        *bool  `json:"active"`
}

// RegisterBusinessRBACRoutes registers the internal S3 sync endpoint. It is
// deliberately mounted before the global Auth middleware and authenticated
// solely by X-Internal-Key (never produces a business identity).
func RegisterBusinessRBACRoutes(r *gin.Engine) {
	bc := businessrbac.Config()
	secret := ""
	if bc != nil {
		secret = bc.InternalAuthSecret
	}
	r.POST("/api/v1/internal/business-rbac/sync", func(c *gin.Context) {
		if secret == "" {
			c.JSON(http.StatusServiceUnavailable, gin.H{"success": false, "error": "internal key not configured"})
			return
		}
		provided := c.GetHeader("X-Internal-Key")
		if provided == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(secret)) != 1 {
			c.JSON(http.StatusUnauthorized, gin.H{"success": false, "error": "invalid internal key"})
			return
		}
		store := businessrbac.MappingStore()
		if store == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"success": false, "error": "mapping store unavailable"})
			return
		}
		var req BusinessSyncRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": err.Error()})
			return
		}
		active := true
		if req.Active != nil {
			active = *req.Active
		}
		ctx := c.Request.Context()
		switch strings.ToLower(strings.TrimSpace(req.Type)) {
		case "user":
			externalID := strings.TrimSpace(req.ExternalUserID)
			if externalID == "" {
				c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "externalUserId required"})
				return
			}
			tenantID := uint64(0)
			if req.ExternalTenantID > 0 {
				workspace, err := store.UpsertTenant(ctx, uint64(req.ExternalTenantID), "", true)
				if err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": err.Error()})
					return
				}
				tenantID = workspace.ID
			}
			user, err := store.UpsertUser(ctx, externalID, req.Username, "", active, tenantID, req.WorkspaceRole)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": err.Error()})
				return
			}
			c.JSON(http.StatusOK, gin.H{"success": true, "id": user.ID, "externalUserId": externalID, "active": user.IsActive})
		case "tenant":
			if req.ExternalTenantID <= 0 {
				c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "externalTenantId required"})
				return
			}
			if !active {
				// Unbind: soft-delete the workspace without reusing its UUID/ID.
				tenant, err := store.GetTenantByExternalID(ctx, uint64(req.ExternalTenantID))
				if err != nil || tenant == nil {
					c.JSON(http.StatusOK, gin.H{"success": true, "unbound": true})
					return
				}
				if err := store.DeleteTenantByExternalID(ctx, uint64(req.ExternalTenantID)); err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": err.Error()})
					return
				}
				c.JSON(http.StatusOK, gin.H{"success": true, "unbound": true, "id": strconv.FormatUint(tenant.ID, 10)})
				return
			}
			tenant, err := store.UpsertTenant(ctx, uint64(req.ExternalTenantID), req.Name, true)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": err.Error()})
				return
			}
			c.JSON(http.StatusOK, gin.H{"success": true, "id": tenant.ID, "externalTenantId": req.ExternalTenantID})
		default:
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "unknown sync type"})
		}
	})
}
