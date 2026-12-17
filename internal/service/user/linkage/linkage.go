package linkage

import (
	"context"
	"time"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/samber/lo"
	"golang.org/x/sync/errgroup"
)

const defaultLinkageTimeout = 5 * time.Second

// IProvider 外部身份源的联动能力。
//
// 只声明停用、不声明启用：外部账号的恢复通常由人事系统或目录服务侧主导，
// 平台擅自恢复会让权限状态与真实人事状态脱节。
//
//go:generate mockgen -source=./linkage.go -package=linkagemocks -destination=./mocks/linkage.mock.go -typed IProvider
type IProvider interface {
	// Name 身份源标识，与 domain.UserIdentity.Provider 对齐
	Name() string
	// Disable 在身份源侧停用该身份
	Disable(ctx context.Context, identity domain.UserIdentity) error
}

// Target 停用前的联动预览项：告诉管理员这个身份能否联动到外部
type Target struct {
	Provider string `json:"provider"`
	Identity string `json:"identity"`
	Linkable bool   `json:"linkable"`
	Reason   string `json:"reason"`
}

// Result 单个身份的联动执行结果
type Result struct {
	Provider string `json:"provider"`
	Identity string `json:"identity"`
	Success  bool   `json:"success"`
	Message  string `json:"message"`
}

// localOnly 本平台托管的凭证：账号停用后登录闸门已拦截，无需外部联动
var localOnly = map[string]string{
	"local":   "本地口令由本平台托管，停用后登录闸门已拦截，无需外部联动",
	"passkey": "Passkey 凭证由本平台托管，停用后登录闸门已拦截，无需外部联动",
}

const unsupportedReason = "该身份源暂未接入联动能力"

// Registry 联动适配器注册表：按身份源标识分发，未注册的一律按不可联动处理
type Registry struct {
	providers map[string]IProvider
}

func NewRegistry(providers ...IProvider) *Registry {
	return &Registry{
		providers: lo.SliceToMap(providers, func(p IProvider) (string, IProvider) {
			return p.Name(), p
		}),
	}
}

// unavailable 说明该身份源为何不可联动，返回 false 表示可以联动
func (r *Registry) unavailable(provider string) (string, bool) {
	if reason, ok := localOnly[provider]; ok {
		return reason, true
	}
	if _, ok := r.providers[provider]; !ok {
		return unsupportedReason, true
	}
	return "", false
}

// Preview 列出该用户已绑定的身份及其联动能力，供管理员在停用弹窗中勾选
func (r *Registry) Preview(identities []domain.UserIdentity) []Target {
	return lo.Map(identities, func(id domain.UserIdentity, _ int) Target {
		target := Target{Provider: id.Provider, Identity: id.IdentityKey()}
		if reason, ok := r.unavailable(id.Provider); ok {
			target.Reason = reason
			return target
		}

		target.Linkable = true
		return target
	})
}

// Disable 按勾选并发执行外部停用，并为每个外部调用设置独立超时。
// 单个身份源失败不阻断其余：本地停用已经生效，外部失败只能如实回传由管理员补救，回滚反而会留下仍然可用的外部账号。
func (r *Registry) Disable(ctx context.Context, identities []domain.UserIdentity, selected []string) []Result {
	chosen := lo.SliceToMap(selected, func(name string) (string, struct{}) {
		return name, struct{}{}
	})

	targets := lo.Filter(identities, func(id domain.UserIdentity, _ int) bool {
		_, ok := chosen[id.Provider]
		return ok
	})
	if len(targets) == 0 {
		return []Result{}
	}

	results := make([]Result, len(targets))
	var eg errgroup.Group
	for i, id := range targets {
		idx, identity := i, id
		eg.Go(func() error {
			res := Result{Provider: identity.Provider, Identity: identity.IdentityKey()}
			if reason, ok := r.unavailable(identity.Provider); ok {
				res.Message = reason
				results[idx] = res
				return nil
			}

			callCtx, cancel := context.WithTimeout(ctx, defaultLinkageTimeout)
			defer cancel()
			if err := r.providers[identity.Provider].Disable(callCtx, identity); err != nil {
				res.Message = err.Error()
				results[idx] = res
				return nil
			}

			res.Success = true
			results[idx] = res
			return nil
		})
	}
	_ = eg.Wait()
	return results
}
