package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// BusinessRBACConfig configures the v1.1 "通用 RBAC 嵌入 WeKnora" integration.
//
// All knobs are environment-driven; no config.yaml changes are required.
// When Enabled is false the server runs stock WeKnora 0.9.x behaviour.
type BusinessRBACConfig struct {
	Enabled           bool   `yaml:"enabled"             json:"enabled"`
	LoginURL          string `yaml:"login_url"           json:"login_url"`
	AuthorizeURL      string `yaml:"authorize_url"       json:"authorize_url"`
	InternalAuthSecret string `yaml:"internal_auth_secret" json:"-"`
	// DefaultKBDomain is the resourceId sent to /authorize for KB_READ when the
	// route does not carry an explicit domain (design 4.1: clinical / admin).
	DefaultKBDomain string `yaml:"default_kb_domain" json:"default_kb_domain"`
	// AuthorizeTimeoutMs bounds the /authorize call; timeout is fail-closed DENY.
	AuthorizeTimeoutMs int `yaml:"authorize_timeout_ms" json:"authorize_timeout_ms"`
}

func applyBusinessRBACEnvOverrides(cfg *Config) {
	if cfg == nil {
		return
	}
	enabled, _ := strconv.ParseBool(strings.TrimSpace(os.Getenv("BUSINESS_RBAC_ENABLED")))
	bc := &BusinessRBACConfig{
		Enabled:            enabled,
		LoginURL:           strings.TrimSpace(os.Getenv("BUSINESS_LOGIN_URL")),
		AuthorizeURL:       strings.TrimSpace(os.Getenv("BUSINESS_AUTHORIZE_URL")),
		InternalAuthSecret: strings.TrimSpace(os.Getenv("AI_INTERNAL_AUTH_SECRET")),
		DefaultKBDomain:    strings.TrimSpace(os.Getenv("BUSINESS_KB_DEFAULT_DOMAIN")),
		AuthorizeTimeoutMs: 3000,
	}
	if bc.DefaultKBDomain == "" {
		bc.DefaultKBDomain = "clinical"
	}
	if v := strings.TrimSpace(os.Getenv("BUSINESS_AUTHORIZE_TIMEOUT_MS")); v != "" {
		if ms, err := strconv.Atoi(v); err == nil && ms > 0 {
			bc.AuthorizeTimeoutMs = ms
		}
	}
	cfg.BusinessRBAC = bc

	if bc.Enabled {
		fmt.Printf("[config] business RBAC enabled: login=%q authorize=%q internal_key_configured=%v\n",
			bc.LoginURL, bc.AuthorizeURL, bc.InternalAuthSecret != "")
	}
}
