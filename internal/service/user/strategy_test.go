package user

import (
	"context"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	domainmocks "github.com/Duke1616/eiam/internal/domain/mocks"
	"github.com/Duke1616/eiam/internal/errs"
	repomocks "github.com/Duke1616/eiam/internal/repository/mocks"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestLDAPVerification(t *testing.T) {
	provider := domain.LDAP.String()
	ldapID := domain.UserIdentity{Provider: provider, IdentityID: "staff-1"}
	other := domain.UserIdentity{Provider: "other", IdentityID: "staff-2"}
	testCases := []struct {
		name             string
		identities       []domain.UserIdentity
		authErr, wantErr error
	}{
		{"只选取同一身份源的凭据", []domain.UserIdentity{other, ldapID}, nil, nil},
		{"只有其他身份源时拒绝", []domain.UserIdentity{other}, nil, errs.ErrProviderNotFound},
		{"目录超时", nil, context.DeadlineExceeded, context.DeadlineExceeded},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			directory := domainmocks.NewMockCredentialProvider(gomock.NewController(t))
			directory.EXPECT().Authenticate(ctx, "alice", "password").Return(domain.User{Identities: tc.identities}, tc.authErr)
			strategy := newLdapAuthStrategy(map[string]domain.CredentialProvider{provider: directory})
			u, id, err := strategy.Verify(ctx, &PasswordCredential{Username: "alice", Password: "password"})
			require.ErrorIs(t, err, tc.wantErr)
			if tc.wantErr != nil {
				require.Zero(t, id)
				require.Zero(t, u)
				return
			}
			require.Equal(t, ldapID, id)
			require.Equal(t, domain.Source(provider), u.Source)
			require.True(t, strategy.SupportsMFA())
		})
	}
}

func TestOIDCVerification(t *testing.T) {
	testCases := []struct{ name, username, wantName string }{
		{"使用外部用户名", "alice", "alice"},
		{"用户名缺失时回退到外部标识", "", "external-1"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			strategy := newOidcAuthStrategy()
			payload := domain.OidcIdentity{Provider: "staff", Username: tc.username, ExternalID: "external-1", Email: "alice@example.org"}
			u, id, err := strategy.Verify(t.Context(), payload)
			require.NoError(t, err)
			require.Equal(t, tc.wantName, u.Username)
			require.Equal(t, payload.Email, u.Email)
			require.Equal(t, domain.Source(payload.Provider), u.Source)
			require.Equal(t, payload.ExternalID, id.IdentityID)
			require.Equal(t, payload.Provider, id.Provider)
			require.True(t, strategy.SupportsMFA())
		})
	}
}

func TestPasskeyVerification(t *testing.T) {
	testCases := []struct {
		name      string
		lookupErr error
	}{
		{"使用已验证的用户编号", nil},
		{"用户读取失败", context.Canceled},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			repo := repomocks.NewMockIUserRepository(gomock.NewController(t))
			ctx := t.Context()
			repo.EXPECT().FindById(ctx, int64(9)).Return(domain.User{ID: 9}, tc.lookupErr)
			strategy := newPasskeyAuthStrategy(repo)
			u, id, err := strategy.Verify(ctx, int64(9))
			require.ErrorIs(t, err, tc.lookupErr)
			require.Zero(t, id)
			if tc.lookupErr != nil {
				require.Zero(t, u)
				return
			}
			require.Equal(t, int64(9), u.ID)
			require.False(t, strategy.SupportsMFA())
		})
	}
}

func TestRejectInvalidCredentials(t *testing.T) {
	testCases := []struct {
		name     string
		strategy IAuthStrategy
		payload  any
	}{
		{"LDAP 空指针", newLdapAuthStrategy(nil), (*PasswordCredential)(nil)},
		{"LDAP 身份源未配置", newLdapAuthStrategy(nil), PasswordCredential{}},
		{"OIDC 拒绝密码凭据", newOidcAuthStrategy(), PasswordCredential{}},
		{"Passkey 拒绝字符串编号", newPasskeyAuthStrategy(nil), "9"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			u, id, err := tc.strategy.Verify(t.Context(), tc.payload)
			require.Error(t, err)
			require.Zero(t, u)
			require.Zero(t, id)
		})
	}
}
