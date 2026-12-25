package businessrbac

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Tencent/WeKnora/internal/types"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

var (
	ErrMappingNotFound = errors.New("business identity mapping not found")
)

// Store owns the technical mapping between business system IDs and WeKnora's
// internal UUID user rows / integer workspace rows. It never authorizes: the
// business JWT and /api/ai/internal/authorize remain the sole trust root.
type Store struct {
	db *gorm.DB
}

func NewStore(db *gorm.DB) *Store {
	return &Store{db: db}
}

// GetUserByExternalID resolves a shadow user row by sys_user.id.
func (s *Store) GetUserByExternalID(ctx context.Context, externalID string) (*types.User, error) {
	if s == nil || s.db == nil || externalID == "" {
		return nil, ErrMappingNotFound
	}
	var user types.User
	err := s.db.WithContext(ctx).Where("external_user_id = ?", externalID).First(&user).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrMappingNotFound
	}
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// GetTenantByExternalID resolves a workspace by sys_tenant.id (1:1).
func (s *Store) GetTenantByExternalID(ctx context.Context, externalTenantID uint64) (*types.Tenant, error) {
	if s == nil || s.db == nil || externalTenantID == 0 {
		return nil, ErrMappingNotFound
	}
	var tenant types.Tenant
	err := s.db.WithContext(ctx).Where("external_tenant_id = ?", externalTenantID).First(&tenant).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrMappingNotFound
	}
	if err != nil {
		return nil, err
	}
	return &tenant, nil
}

// UpsertUser creates or updates the shadow user row for a sys_user.id.
//
// Disabling a user sets is_active=false while KEEPING the row and its UUID, so
// memberships, sessions and memory_items.subject_id stay intact; re-enabling
// reuses the same UUID. Synthetic username/email avoid collisions with native
// WeKnora users (users.username / users.email are NOT NULL UNIQUE).
func (s *Store) UpsertUser(ctx context.Context, externalUserID, username, email string, active bool, tenantID uint64) (*types.User, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("business mapping store unavailable")
	}
	externalUserID = strings.TrimSpace(externalUserID)
	if externalUserID == "" {
		return nil, errors.New("external_user_id is required")
	}
	user, err := s.GetUserByExternalID(ctx, externalUserID)
	if err != nil && !errors.Is(err, ErrMappingNotFound) {
		return nil, err
	}
	if user != nil {
		updates := map[string]interface{}{"is_active": active}
		if tenantID > 0 {
			updates["tenant_id"] = tenantID
		}
		if username != "" {
			updates["username"] = shadowUsername(externalUserID, username)
		}
		if email != "" {
			updates["email"] = shadowEmail(externalUserID)
		}
		if err := s.db.WithContext(ctx).Model(&types.User{}).Where("id = ?", user.ID).Updates(updates).Error; err != nil {
			return nil, err
		}
		return s.GetUserByExternalID(ctx, externalUserID)
	}

	now := time.Now().UTC()
	created := &types.User{
		ID:           uuid.NewString(),
		Username:     shadowUsername(externalUserID, username),
		Email:        shadowEmail(externalUserID),
		PasswordHash:   "business-rbac:external",
		ExternalUserID: &externalUserID,
		TenantID:       tenantID,
		IsActive:       active,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.db.WithContext(ctx).Create(created).Error; err != nil {
		return nil, fmt.Errorf("create shadow user %s: %w", externalUserID, err)
	}
	return created, nil
}

// UpsertTenant binds a WeKnora workspace 1:1 to sys_tenant.id.
// Unbinding soft-deletes the workspace row; its UUID/ID is never reused.
func (s *Store) UpsertTenant(ctx context.Context, externalTenantID uint64, name string, active bool) (*types.Tenant, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("business mapping store unavailable")
	}
	if externalTenantID == 0 {
		return nil, errors.New("external_tenant_id is required")
	}
	tenant, err := s.GetTenantByExternalID(ctx, externalTenantID)
	if err != nil && !errors.Is(err, ErrMappingNotFound) {
		return nil, err
	}
	if tenant != nil {
		status := "active"
		if !active {
			status = "inactive"
		}
		updates := map[string]interface{}{"status": status}
		if name != "" {
			updates["name"] = name
		}
		if err := s.db.WithContext(ctx).Model(&types.Tenant{}).Where("id = ?", tenant.ID).Updates(updates).Error; err != nil {
			return nil, err
		}
		return s.GetTenantByExternalID(ctx, externalTenantID)
	}
	if !active {
		return nil, ErrMappingNotFound
	}

	extID := int64(externalTenantID)
	now := time.Now().UTC()
	created := &types.Tenant{
		Name:              strings.TrimSpace(name),
		Status:            "active",
		Business:          "pet-hospital",
		ExternalTenantID:  &extID,
		StorageQuota:      10737418240,
		RetrieverEngines:  types.RetrieverEngines{Engines: []types.RetrieverEngineParams{}},
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if created.Name == "" {
		created.Name = "tenant-" + strconv.FormatUint(externalTenantID, 10)
	}
	if err := s.db.WithContext(ctx).Create(created).Error; err != nil {
		return nil, fmt.Errorf("create workspace for external_tenant_id=%d: %w", externalTenantID, err)
	}
	return created, nil
}

// DeleteTenantByExternalID soft-deletes the workspace bound to sys_tenant.id.
// The old workspace UUID/ID is never reused; a later rebind creates a new row.
func (s *Store) DeleteTenantByExternalID(ctx context.Context, externalTenantID uint64) error {
	if s == nil || s.db == nil || externalTenantID == 0 {
		return ErrMappingNotFound
	}
	return s.db.WithContext(ctx).Where("external_tenant_id = ?", externalTenantID).
		Delete(&types.Tenant{}).Error
}

func shadowUsername(externalID, username string) string {
	name := strings.TrimSpace(username)
	if name == "" {
		return "biz-" + externalID
	}
	return "biz-" + externalID + "-" + name
}

func shadowEmail(externalID string) string {
	return "biz-" + externalID + "@business.local"
}
