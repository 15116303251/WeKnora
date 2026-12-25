// Package businessrbac implements the WeKnora side of the v1.1
// "通用 RBAC 嵌入 WeKnora" design: business JWT verification, technical
// external-user/external-tenant mapping, login proxy, and the fail-closed
// authorization callback to the business system.
package businessrbac

import (
	"strconv"
	"sync"

	"github.com/Tencent/WeKnora/internal/config"
	"gorm.io/gorm"
)

var (
	runtimeMu sync.RWMutex
	runtimeCfg *config.BusinessRBACConfig
	runtimeStore *Store
)

// Init is called once from container.initDatabase after migrations succeed,
// so every middleware and handler can reach the mapping store without
// changing existing dig interfaces or gin handler constructors.
func Init(cfg *config.Config, db *gorm.DB) {
	runtimeMu.Lock()
	defer runtimeMu.Unlock()
	if cfg != nil {
		runtimeCfg = cfg.BusinessRBAC
	}
	if db != nil {
		runtimeStore = NewStore(db)
	}
}

func Config() *config.BusinessRBACConfig {
	runtimeMu.RLock()
	defer runtimeMu.RUnlock()
	return runtimeCfg
}

func MappingStore() *Store {
	runtimeMu.RLock()
	defer runtimeMu.RUnlock()
	return runtimeStore
}

// Enabled reports whether business RBAC mode is active.
func Enabled() bool {
	c := Config()
	return c != nil && c.Enabled
}

// Context keys attached by the business JWT / authorization middleware.
type contextKey string

const (
	BusinessClaimsKey contextKey = "business_rbac_claims"
	ScopeFilterKey    contextKey = "business_rbac_scope_filter"
	ApprovalRoutedKey contextKey = "business_rbac_approval_routed"
	RawJWTKey         contextKey = "business_rbac_raw_jwt"
)

// Claims is the subset of business JWT claims consumed by WeKnora (design 3.2).
type Claims struct {
	UserID       int64    `json:"userId"`
	TenantID     int64    `json:"tenantId"`
	Username     string   `json:"username"`
	RoleCodes    []string `json:"roleCodes"`
	TokenVersion int64    `json:"tokenVersion"`
	GroupID      *int64   `json:"groupId"`
	BranchID     *int64   `json:"branchId"`
	BranchIDs    []int64  `json:"branchIds"`
	Subject      string   `json:"sub"`
}

// IsBusinessJWT reports whether the claims carry the business system's identity
// claims (userId + tenantId, no WeKnora user_id claim). Used to distinguish
// business JWTs from native WeKnora tokens sharing the same JWT_SECRET.
func IsBusinessJWT(raw string, claims map[string]interface{}) bool {
	if raw == "" || claims == nil {
		return false
	}
	if _, hasNative := claims["user_id"]; hasNative {
		return false
	}
	_, hasUserID := claims["userId"]
	_, hasTenantID := claims["tenantId"]
	return hasUserID && hasTenantID
}

// ExternalUserID returns the technical mapping value for sys_user.id.
func ExternalUserID(userID int64) string {
	return strconv.FormatInt(userID, 10)
}
