package businessrbac

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Tencent/WeKnora/internal/types"
)

// AuthorizeRequest is the v1.1 design 4.2 request body sent to
// POST /api/ai/internal/authorize. Identity is NEVER sent in the body.
type AuthorizeRequest struct {
	Action       string                 `json:"action"`
	ResourceType string                 `json:"resourceType"`
	ResourceID   string                 `json:"resourceId,omitempty"`
	Context      map[string]interface{} `json:"context,omitempty"`
}

// AuthorizeDecision is the data payload of the business system's Result<T>.
type AuthorizeDecision struct {
	Decision        string                 `json:"decision"`
	PermissionCodes []string               `json:"permissionCodes"`
	ScopeFilter     map[string]interface{} `json:"scopeFilter"`
	Reason          string                 `json:"reason"`
	CacheTTLMS      FlexInt64              `json:"cacheTtlMs"`
	ApprovalRouted  bool                   `json:"approvalRouted"`
}

// FlexInt64 accepts both JSON numbers and JSON string-encoded numbers
// (the business system's global Jackson rule serializes Long as string).
type FlexInt64 int64

func (f *FlexInt64) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return err
	}
	*f = FlexInt64(n)
	return nil
}

type resultEnvelope struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

// LoginResult carries the business JWT and its bound WeKnora internal rows.
type LoginResult struct {
	Token      string
	User       *types.User
	Workspace  *types.Tenant
	Claims     *Claims
}

var httpClient = &http.Client{Timeout: 5 * time.Second}

// BusinessLogin proxies username/password to the business system's
// /api/admin/auth/login endpoint. WeKnora never stores a password hash,
// never compares passwords locally, and never signs its own login token.
func BusinessLogin(ctx context.Context, username, password string) (*LoginResult, error) {
	cfg := Config()
	if cfg == nil || !cfg.Enabled || cfg.LoginURL == "" {
		return nil, errors.New("business login proxy is not configured")
	}
	body, err := json.Marshal(map[string]string{
		"username": username,
		"password": password,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.LoginURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("business login unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var env resultEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("invalid business login response: %w", err)
	}
	if env.Code != 200 {
		return nil, fmt.Errorf("business login rejected (code=%d): %s", env.Code, env.Msg)
	}
	var data struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil || strings.TrimSpace(data.Token) == "" {
		return nil, errors.New("business login response missing token")
	}
	claims, _, err := ParseBusinessClaims(data.Token)
	if err != nil {
		return nil, err
	}
	store := MappingStore()
	if store == nil {
		return nil, errors.New("business mapping store unavailable")
	}
	workspace, err := store.UpsertTenant(ctx, uint64(claims.TenantID), "", true)
	if err != nil {
		return nil, err
	}
	// workspaceRole hint from the JWT roleCodes (UI display only; the S3
	// permission-code sync remains the authoritative source).
	user, err := store.UpsertUser(ctx, ExternalUserID(claims.UserID), claims.Username, "", true, workspace.ID,
		strings.Join(claims.RoleCodes, ","))
	if err != nil {
		return nil, err
	}
	return &LoginResult{Token: data.Token, User: user, Workspace: workspace, Claims: claims}, nil
}

// Authorize calls POST /api/ai/internal/authorize with the raw business JWT
// and the independent service-to-service key X-Internal-Key.
//
// Any error, non-200 envelope code, timeout, or decision != ALLY is returned
// as DENY so callers fail closed (design 4.2 / hard constraint 5).
func Authorize(ctx context.Context, rawJWT string, req AuthorizeRequest) (*AuthorizeDecision, error) {
	deny := func(reason string) (*AuthorizeDecision, error) {
		return &AuthorizeDecision{Decision: "DENY", Reason: reason}, nil
	}
	cfg := Config()
	if cfg == nil || !cfg.Enabled {
		return deny("business RBAC disabled")
	}
	if cfg.AuthorizeURL == "" || cfg.InternalAuthSecret == "" {
		return deny("authorize endpoint or internal secret not configured, fail-closed")
	}
	if strings.TrimSpace(rawJWT) == "" {
		return deny("missing business JWT, fail-closed")
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.AuthorizeURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-Internal-Key", cfg.InternalAuthSecret)
	httpReq.Header.Set("Authorization", "Bearer "+strings.TrimSpace(rawJWT))
	timeout := time.Duration(cfg.AuthorizeTimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := httpClient.Do(httpReq.WithContext(callCtx))
	if err != nil {
		return deny("authorize unreachable or timeout, fail-closed: " + err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return deny(fmt.Sprintf("authorize HTTP %d, fail-closed", resp.StatusCode))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return deny("authorize read error, fail-closed")
	}
	var env resultEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return deny("authorize envelope invalid, fail-closed")
	}
	if env.Code != 200 {
		return deny(fmt.Sprintf("authorize rejected code=%d, fail-closed", env.Code))
	}
	var d AuthorizeDecision
	if err := json.Unmarshal(env.Data, &d); err != nil {
		return deny("authorize payload invalid, fail-closed")
	}
	if d.Decision != "ALLOW" {
		if d.Reason == "" {
			d.Reason = "authorize denied"
		}
		d.Decision = "DENY"
	}
	return &d, nil
}
