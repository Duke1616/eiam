package linkage

import (
	"context"
	"errors"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	linkagemocks "github.com/Duke1616/eiam/internal/service/user/linkage/mocks"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func newProvider(t *testing.T, ctrl *gomock.Controller, name string) *linkagemocks.MockIProvider {
	t.Helper()
	p := linkagemocks.NewMockIProvider(ctrl)
	p.EXPECT().Name().Return(name).AnyTimes()
	return p
}

func TestRegistry_Preview(t *testing.T) {
	testCases := []struct {
		name       string
		identities []domain.UserIdentity
		want       []Target
	}{
		{
			name:       "已注册适配器的身份可联动",
			identities: []domain.UserIdentity{{Provider: "ldap", LdapInfo: domain.LdapInfo{DN: "uid=alice,dc=example"}}},
			want:       []Target{{Provider: "ldap", Identity: "uid=alice,dc=example", Linkable: true}},
		},
		{
			name:       "本平台托管的凭证无需联动",
			identities: []domain.UserIdentity{{Provider: "passkey", IdentityID: "cred-1"}},
			want: []Target{{
				Provider: "passkey",
				Identity: "cred-1",
				Reason:   localOnly["passkey"],
			}},
		},
		{
			name:       "未注册适配器的身份源按不可联动回传",
			identities: []domain.UserIdentity{{Provider: "feishu", FeishuInfo: domain.FeishuInfo{UserID: "u-1"}}},
			want: []Target{{
				Provider: "feishu",
				Identity: "u-1",
				Reason:   unsupportedReason,
			}},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			reg := NewRegistry(newProvider(t, ctrl, "ldap"))
			assert.Equal(t, tc.want, reg.Preview(tc.identities))
		})
	}
}

func TestRegistry_Disable(t *testing.T) {
	ldapIdentity := domain.UserIdentity{Provider: "ldap", LdapInfo: domain.LdapInfo{DN: "uid=alice,dc=example"}}
	wechatIdentity := domain.UserIdentity{Provider: "wechat", WechatInfo: domain.WechatInfo{UserID: "wx-1"}}
	passkeyIdentity := domain.UserIdentity{Provider: "passkey", IdentityID: "cred-1"}

	testCases := []struct {
		name       string
		identities []domain.UserIdentity
		selected   []string
		mockSetup  func(ldap, wechat *linkagemocks.MockIProvider)
		want       []Result
	}{
		{
			name:       "未勾选任何身份源时不触发外部调用",
			identities: []domain.UserIdentity{ldapIdentity},
			selected:   nil,
			mockSetup:  func(_, _ *linkagemocks.MockIProvider) {},
			want:       []Result{},
		},
		{
			name:       "勾选已注册身份源停用成功",
			identities: []domain.UserIdentity{ldapIdentity},
			selected:   []string{"ldap"},
			mockSetup: func(ldap, _ *linkagemocks.MockIProvider) {
				ldap.EXPECT().Disable(gomock.Any(), ldapIdentity).Return(nil)
			},
			want: []Result{{Provider: "ldap", Identity: "uid=alice,dc=example", Success: true}},
		},
		{
			name:       "单个身份源失败不阻断其余",
			identities: []domain.UserIdentity{ldapIdentity, wechatIdentity},
			selected:   []string{"ldap", "wechat"},
			mockSetup: func(ldap, wechat *linkagemocks.MockIProvider) {
				ldap.EXPECT().Disable(gomock.Any(), ldapIdentity).Return(errors.New("目录服务不可达"))
				wechat.EXPECT().Disable(gomock.Any(), wechatIdentity).Return(nil)
			},
			want: []Result{
				{Provider: "ldap", Identity: "uid=alice,dc=example", Message: "目录服务不可达"},
				{Provider: "wechat", Identity: "wx-1", Success: true},
			},
		},
		{
			name:       "勾选未注册身份源回传不可联动原因",
			identities: []domain.UserIdentity{{Provider: "feishu", FeishuInfo: domain.FeishuInfo{UserID: "u-1"}}},
			selected:   []string{"feishu"},
			mockSetup:  func(_, _ *linkagemocks.MockIProvider) {},
			want: []Result{{
				Provider: "feishu",
				Identity: "u-1",
				Message:  unsupportedReason,
			}},
		},
		{
			name:       "勾选本平台托管凭证回传无需联动原因",
			identities: []domain.UserIdentity{passkeyIdentity},
			selected:   []string{"passkey"},
			mockSetup:  func(_, _ *linkagemocks.MockIProvider) {},
			want: []Result{{
				Provider: "passkey",
				Identity: "cred-1",
				Message:  localOnly["passkey"],
			}},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			ldap := newProvider(t, ctrl, "ldap")
			wechat := newProvider(t, ctrl, "wechat")
			tc.mockSetup(ldap, wechat)

			reg := NewRegistry(ldap, wechat)
			assert.Equal(t, tc.want, reg.Disable(context.Background(), tc.identities, tc.selected))
		})
	}
}
