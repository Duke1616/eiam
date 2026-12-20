package user

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Duke1616/ecmdb/pkg/cryptox"
	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	repomocks "github.com/Duke1616/eiam/internal/repository/mocks"
	idsourcemocks "github.com/Duke1616/eiam/internal/service/identity_source/mocks"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/crypto/bcrypt"
)

func TestTOTPEnrollment(t *testing.T) {
	testCases := []struct {
		name                       string
		invalidCode, invalidSecret bool
		saveErr                    error
	}{
		{name: "验证通过后加密保存并可停用"},
		{name: "验证码格式错误不写入", invalidCode: true},
		{name: "无效密钥不写入", invalidSecret: true},
		{name: "状态写入失败返回原错误", saveErr: context.Canceled},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			repo := repomocks.NewMockIUserRepository(ctrl)
			cm := cryptox.NewCryptoManager("v1").Register("v1", cryptox.MustNewAESCryptoV2(strings.Repeat("a", 32)))
			svc := userService{repo: repo, cm: cm}
			ctx := t.Context()
			const uid int64 = 7
			repo.EXPECT().FindById(ctx, uid).Return(domain.User{Username: "alice"}, nil)
			secret, url, err := svc.GenerateTOTPSetup(ctx, uid)
			require.NoError(t, err)
			require.Contains(t, url, "alice")
			code, err := totp.GenerateCode(secret, time.Now())
			require.NoError(t, err)
			if tc.invalidSecret {
				secret = "!"
			}
			if tc.invalidCode {
				code = "invalid"
			}
			if tc.invalidSecret || tc.invalidCode {
				require.Error(t, svc.VerifyAndEnableTOTP(ctx, uid, code, secret))
				return
			}
			repo.EXPECT().UpdateMfa(ctx, uid, "totp", gomock.Any()).DoAndReturn(func(_ context.Context, _ int64, _, encrypted string) error {
				require.NotEqual(t, secret, encrypted)
				plain, err := cm.Decrypt(encrypted)
				require.NoError(t, err)
				require.Equal(t, secret, plain)
				return tc.saveErr
			})
			require.ErrorIs(t, svc.VerifyAndEnableTOTP(ctx, uid, code, secret), tc.saveErr)
			if tc.saveErr == nil {
				repo.EXPECT().UpdateMfa(ctx, uid, "", "").Return(nil)
				require.NoError(t, svc.DisableMFA(ctx, uid))
			}
		})
	}
}

func TestUpdatePassword(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("previous"), bcrypt.MinCost)
	require.NoError(t, err)
	const next = "NewPass123!"
	testCases := []struct {
		name                     string
		status                   domain.Status
		oldPassword, newPassword string
		wantErr                  error
	}{
		{"停用账号", domain.StatusDisable, "previous", next, errs.ErrUserDisabled},
		{"删除中的账号", domain.StatusDeleting, "previous", next, errs.ErrUserDisabled},
		{"旧密码错误", domain.StatusActive, "wrong", next, errs.ErrInvalidUser},
		{"新密码不符合策略", domain.StatusActive, "previous", "weak", errs.ErrPasswordWeak},
		{"并发修改凭据版本", domain.StatusActive, "previous", next, errs.ErrUserStateChanged},
		{"匹配旧版本后更新", domain.StatusActive, "previous", next, nil},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			repo := repomocks.NewMockIUserRepository(ctrl)
			svc := userService{repo: repo}
			u := domain.User{ID: 7, Version: 4, Password: string(hash), Status: tc.status}
			repo.EXPECT().FindById(t.Context(), u.ID).Return(u, nil)
			if tc.wantErr == nil || tc.wantErr == errs.ErrUserStateChanged {
				repo.EXPECT().CompareAndSetPassword(t.Context(), u.ID, u.Version, u.Password, gomock.Cond(func(s string) bool {
					return bcrypt.CompareHashAndPassword([]byte(s), []byte(next)) == nil
				})).Return(tc.wantErr == nil, nil)
			}
			require.ErrorIs(t, svc.UpdatePassword(t.Context(), u.ID, tc.oldPassword, tc.newPassword), tc.wantErr)
		})
	}
}

func TestConfiguredPasswordRequirements(t *testing.T) {
	cfg := domain.LocalConfig{MinLength: 8, RequireUpper: true, RequireLower: true, RequireDigit: true, RequireSymbol: true}
	testCases := []struct {
		name, password string
		wantErr        error
	}{
		{"符合全部要求", "Strong1!", nil},
		{"长度不足", "Ab1!", errs.ErrPasswordWeak},
		{"缺大写", "strong1!", errs.ErrPasswordWeak},
		{"缺小写", "STRONG1!", errs.ErrPasswordWeak},
		{"缺数字", "Strong!!", errs.ErrPasswordWeak},
		{"缺符号", "Strong12", errs.ErrPasswordWeak},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sources := idsourcemocks.NewMockIService(gomock.NewController(t))
			sources.EXPECT().FindEnabled(t.Context(), domain.LOCAL).Return(domain.IdentitySource{LocalConfig: cfg}, nil)
			svc := userService{idsSvc: sources}
			require.ErrorIs(t, svc.validatePassword(t.Context(), tc.password), tc.wantErr)
		})
	}
}

func TestBindToken(t *testing.T) {
	testCases := []struct {
		name             string
		readErr, saveErr error
	}{
		{name: "绑定到当前账号"},
		{name: "已过期或已使用时不写入", readErr: context.DeadlineExceeded},
		{name: "绑定冲突保留原错误", saveErr: errs.ErrInvalidParams},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			repo := repomocks.NewMockIUserRepository(gomock.NewController(t))
			svc := userService{repo: repo}
			ctx := t.Context()
			identity := domain.OidcIdentity{Provider: "staff", ExternalID: "sub-1"}
			var stored string
			repo.EXPECT().SetBindState(ctx, gomock.Any(), identity).DoAndReturn(func(_ context.Context, token string, _ domain.OidcIdentity) error { stored = token; return nil })
			token, err := svc.GenerateBindToken(ctx, identity)
			require.NoError(t, err)
			require.NotEmpty(t, token)
			require.Equal(t, stored, token)
			repo.EXPECT().GetBindState(ctx, token).Return(identity, tc.readErr)
			wantErr := tc.readErr
			if tc.readErr == nil {
				repo.EXPECT().SaveIdentity(ctx, domain.UserIdentity{UserID: 7, Provider: "staff", IdentityID: "sub-1"}).Return(tc.saveErr)
				wantErr = tc.saveErr
			}
			require.ErrorIs(t, svc.ConsumeBindToken(ctx, 7, token), wantErr)
		})
	}
}
