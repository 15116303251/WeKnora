package openaicompletions

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Tencent/WeKnora/internal/models/api"
	"github.com/Tencent/WeKnora/internal/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func businessIdentityContext(userID string, tenantID *int64) context.Context {
	ctx := types.WithSessionID(context.Background(), "sess-10001")
	ctx = context.WithValue(ctx, types.RequestIDContextKey, "req-10001")
	ctx = context.WithValue(ctx, types.UserContextKey, &types.User{ExternalUserID: &userID})
	ctx = context.WithValue(ctx, types.TenantInfoContextKey, &types.Tenant{ExternalTenantID: tenantID})
	return ctx
}

func TestLitellmUserID(t *testing.T) {
	id, ok := litellmUserID(1, "10001")
	assert.True(t, ok)
	assert.Equal(t, "t1-u10001", id)
	id, ok = litellmUserID(12, "3")
	assert.True(t, ok)
	assert.Equal(t, "t12-u3", id)

	for _, tc := range []struct {
		tenant int64
		user   string
	}{
		{0, "1"}, {-1, "1"}, {1, ""}, {1, "0"}, {1, "abc"}, {1, "1-2"}, {1, "  "},
	} {
		_, ok := litellmUserID(tc.tenant, tc.user)
		assert.False(t, ok, "should reject tenant=%d user=%q", tc.tenant, tc.user)
	}
}

func TestApplyCallerIdentity(t *testing.T) {
	tid := int64(10000)
	zero := int64(0)

	t.Run("business RBAC session injects verified business identity", func(t *testing.T) {
		body := map[string]any{"model": "glm-flash-lite"}
		meta := applyCallerIdentity(businessIdentityContext("10001", &tid), body)
		assert.Equal(t, "t10000-u10001", body["user"])
		require.NotNil(t, meta)
		assert.Equal(t, map[string]any{
			"user_type":        "ADMIN",
			"tenant_id":        "10000",
			"business_user_id": "10001",
			"session_id":       "sess-10001",
			"request_id":       "req-10001",
		}, meta)
	})

	t.Run("native WeKnora session never injects internal UUID as business user", func(t *testing.T) {
		ctx := types.WithSessionID(context.Background(), "weknora-internal-session")
		body := map[string]any{"model": "glm-flash-lite"}
		meta := applyCallerIdentity(ctx, body)
		assert.Nil(t, meta)
		assert.NotContains(t, body, "user")
	})

	t.Run("empty, non-numeric or zero external user ID is ignored", func(t *testing.T) {
		for _, uid := range []string{"   ", "abc", "0", "1-2"} {
			body := map[string]any{"model": "glm-flash-lite"}
			meta := applyCallerIdentity(businessIdentityContext(uid, &tid), body)
			assert.Nil(t, meta)
			assert.NotContains(t, body, "user")
		}
	})

	t.Run("missing or zero external tenant ID fails closed without bare user ID", func(t *testing.T) {
		for _, tenantID := range []*int64{nil, &zero} {
			body := map[string]any{"model": "glm-flash-lite"}
			meta := applyCallerIdentity(businessIdentityContext("10001", tenantID), body)
			assert.Nil(t, meta)
			assert.NotContains(t, body, "user")
		}
	})
}

func TestCallerIdentitySentToLiteLLM(t *testing.T) {
	t.Setenv("SSRF_WHITELIST", "127.0.0.1")
	tid := int64(10000)

	var bodies []map[string]any
	var headers []http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers = append(headers, r.Header.Clone())
		var body map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		bodies = append(bodies, body)
		if body["stream"] == true {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: " +
				`{"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}` +
				"\n\ndata: [DONE]\n\n"))
			return
		}
		_, _ = w.Write([]byte(
			`{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`,
		))
	}))
	defer server.Close()

	client := New(Config{Endpoint: api.Endpoint{BaseURL: server.URL, Model: "m"}, Settings: api.DefaultOpenAICompletions()})
	messages := []api.Message{{Role: "user", Content: "ping"}}

	_, err := client.Chat(businessIdentityContext("10001", &tid), messages, nil)
	require.NoError(t, err)
	stream, err := client.ChatStream(businessIdentityContext("10001", &tid), messages, nil)
	require.NoError(t, err)
	for range stream {
	}
	_, err = client.Chat(types.WithSessionID(context.Background(), "native-session"), messages, nil)
	require.NoError(t, err)

	require.Len(t, bodies, 3)
	for i := 0; i < 2; i++ {
		assert.Equal(t, "t10000-u10001", bodies[i]["user"])
		var meta map[string]any
		require.NoError(t, json.Unmarshal([]byte(headers[i].Get("x-litellm-spend-logs-metadata")), &meta))
		assert.Equal(t, "ADMIN", meta["user_type"])
		assert.Equal(t, "10000", meta["tenant_id"])
		assert.Equal(t, "10001", meta["business_user_id"])
		assert.Equal(t, "sess-10001", meta["session_id"])
		assert.Equal(t, "req-10001", meta["request_id"])
	}
	assert.NotContains(t, bodies[2], "user")
	assert.Empty(t, headers[2].Get("x-litellm-spend-logs-metadata"))
}
