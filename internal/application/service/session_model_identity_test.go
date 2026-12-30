package service

import (
	"context"
	"errors"
	"testing"
	"time"

	chatpipeline "github.com/Tencent/WeKnora/internal/application/service/chat_pipeline"
	"github.com/Tencent/WeKnora/internal/config"
	"github.com/Tencent/WeKnora/internal/models/chat"
	"github.com/Tencent/WeKnora/internal/types"
	"github.com/stretchr/testify/require"
)

type identityChat = chat.Chat

type sessionIdentityModel struct {
	identityChat
	seen chan string
	err  error
}

func (m *sessionIdentityModel) Chat(
	ctx context.Context, _ []chat.Message, _ *chat.ChatOptions,
) (*types.ChatResponse, error) {
	id, _ := types.SessionIDFromContext(ctx)
	m.seen <- id
	return nil, m.err
}

func TestGenerateTitlePropagatesBusinessSession(t *testing.T) {
	for _, async := range []bool{false, true} {
		name := "sync"
		if async {
			name = "async"
		}
		t.Run(name, func(t *testing.T) {
			model := &sessionIdentityModel{seen: make(chan string, 1), err: errors.New("stop after model call")}
			svc := &sessionService{
				cfg:          &config.Config{Conversation: &config.ConversationConfig{}},
				modelService: &stubModelService{chatModel: model},
			}
			session := &types.Session{ID: "title-session"}
			ctx := types.WithSessionID(context.Background(), "parent-session")
			if async {
				svc.GenerateTitleAsync(ctx, session, "hello", "model", nil)
			} else {
				_, err := svc.GenerateTitle(ctx, session, []types.Message{{Role: "user", Content: "hello"}}, "model")
				require.ErrorIs(t, err, model.err)
			}
			select {
			case id := <-model.seen:
				require.Equal(t, session.ID, id)
			case <-time.After(5 * time.Second):
				t.Fatal("title generation did not reach the model")
			}
		})
	}
}

type identityCaptureModel struct {
	identityChat
	seen chan context.Context
	err  error
}

func (m *identityCaptureModel) Chat(
	ctx context.Context, _ []chat.Message, _ *chat.ChatOptions,
) (*types.ChatResponse, error) {
	m.seen <- ctx
	return nil, m.err
}

// Title generation is an auxiliary LLM call detached from the request. It
// must keep the business caller identity (user + tenant info + request id)
// so applyCallerIdentity can still attribute its LiteLLM spend log.
func TestGenerateTitleAsyncPreservesCallerIdentity(t *testing.T) {
	model := &identityCaptureModel{seen: make(chan context.Context, 1), err: errors.New("stop after model call")}
	svc := &sessionService{
		cfg:          &config.Config{Conversation: &config.ConversationConfig{}},
		modelService: &stubModelService{chatModel: model},
	}
	extUser := "10001"
	extTenant := int64(10000)
	ctx := context.Background()
	ctx = context.WithValue(ctx, types.UserContextKey, &types.User{ExternalUserID: &extUser})
	ctx = context.WithValue(ctx, types.TenantInfoContextKey, &types.Tenant{ExternalTenantID: &extTenant})
	ctx = context.WithValue(ctx, types.RequestIDContextKey, "req-10001")

	svc.GenerateTitleAsync(ctx, &types.Session{ID: "title-session"}, "hello", "model", nil)
	select {
	case got := <-model.seen:
		u, ok := got.Value(types.UserContextKey).(*types.User)
		require.True(t, ok, "user identity dropped from async title context")
		require.NotNil(t, u.ExternalUserID)
		require.Equal(t, extUser, *u.ExternalUserID)
		ti, ok := got.Value(types.TenantInfoContextKey).(*types.Tenant)
		require.True(t, ok, "tenant info dropped from async title context")
		require.NotNil(t, ti.ExternalTenantID)
		require.Equal(t, extTenant, *ti.ExternalTenantID)
		rid, ok := types.RequestIDFromContext(got)
		require.True(t, ok)
		require.Equal(t, "req-10001", rid)
		sid, ok := types.SessionIDFromContext(got)
		require.True(t, ok)
		require.Equal(t, "title-session", sid)
	case <-time.After(5 * time.Second):
		t.Fatal("title generation did not reach the model")
	}
}

type sessionIdentityPlugin struct{ seen []string }

func (p *sessionIdentityPlugin) ActivationEvents() []types.EventType {
	return []types.EventType{types.CHAT_COMPLETION}
}

func (p *sessionIdentityPlugin) OnEvent(
	ctx context.Context, _ types.EventType, _ *types.ChatManage, next func() *chatpipeline.PluginError,
) *chatpipeline.PluginError {
	id, _ := types.SessionIDFromContext(ctx)
	p.seen = append(p.seen, id)
	return next()
}

func TestKnowledgeQAByEventPropagatesBusinessSession(t *testing.T) {
	plugin := &sessionIdentityPlugin{}
	events := chatpipeline.NewEventManager()
	events.Register(plugin)
	svc := &sessionService{eventManager: events}
	ctx := context.Background()
	for _, id := range []string{"session-a", "session-a", "session-b", ""} {
		cm := &types.ChatManage{}
		cm.SessionID = id
		require.NoError(t, svc.KnowledgeQAByEvent(ctx, cm, plugin.ActivationEvents()))
	}
	require.Equal(t, []string{"session-a", "session-a", "session-b", ""}, plugin.seen)
}
