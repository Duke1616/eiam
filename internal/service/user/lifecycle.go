package user

import (
	"context"
	"fmt"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	"github.com/Duke1616/eiam/internal/repository"
	"github.com/Duke1616/eiam/internal/service/permission"
	"github.com/Duke1616/eiam/internal/service/user/linkage"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/Duke1616/eiam/pkg/sessionx"
	"github.com/samber/lo"
	"golang.org/x/sync/errgroup"
)

const maxBatchDeleteConcurrency = 5

// ILifecycleService 编排全局账号状态及其关联数据的变更。
//
//go:generate mockgen -source=./lifecycle.go -package=usermocks -destination=./mocks/lifecycle.mock.go -typed ILifecycleService
type ILifecycleService interface {
	// PreviewLinkage 预览该用户已绑定的身份及其外部联动能力
	PreviewLinkage(ctx context.Context, uid int64) ([]linkage.Target, error)
	// Disable 停用账号：本地立即关门并吊销会话，再按勾选联动外部身份源
	Disable(ctx context.Context, uid int64, providers []string) ([]linkage.Result, error)
	// Enable 恢复账号本地状态，外部身份源不自动恢复
	Enable(ctx context.Context, uid int64) error
	// Delete 彻底删除已停用账号，级联清理本地全部痕迹，不触碰外部身份源
	Delete(ctx context.Context, uid int64) error
	// BatchDelete 返回逐账号的删除结果，便于调用方只重试失败项。
	BatchDelete(ctx context.Context, ids []int64) ([]DeleteResult, error)
}

type DeleteResult struct {
	UserID int64
	Err    error
}

type lifecycleService struct {
	repo       repository.IUserRepository
	groupRepo  repository.IGroupRepository
	deptRepo   repository.IDepartmentRepository
	tenantRepo repository.ITenantRepository
	tokenRepo  repository.IPersonalTokenRepository
	permSvc    permission.IPermissionService
	linkage    *linkage.Registry
}

func NewLifecycleService(
	repo repository.IUserRepository,
	groupRepo repository.IGroupRepository,
	deptRepo repository.IDepartmentRepository,
	tenantRepo repository.ITenantRepository,
	tokenRepo repository.IPersonalTokenRepository,
	permSvc permission.IPermissionService,
	reg *linkage.Registry,
) ILifecycleService {
	return &lifecycleService{
		repo:       repo,
		groupRepo:  groupRepo,
		deptRepo:   deptRepo,
		tenantRepo: tenantRepo,
		tokenRepo:  tokenRepo,
		permSvc:    permSvc,
		linkage:    reg,
	}
}

func (s *lifecycleService) PreviewLinkage(ctx context.Context, uid int64) ([]linkage.Target, error) {
	if err := checkLifecycleScope(ctx); err != nil {
		return nil, err
	}
	u, err := s.repo.FindById(ctx, uid)
	if err != nil {
		return nil, err
	}

	return s.linkage.Preview(u.Identities), nil
}

func (s *lifecycleService) Disable(ctx context.Context, uid int64, providers []string) ([]linkage.Result, error) {
	if err := checkLifecycleScope(ctx); err != nil {
		return nil, err
	}
	if err := checkNotSelf(ctx, uid); err != nil {
		return nil, err
	}
	u, err := s.repo.FindById(ctx, uid)
	if err != nil {
		return nil, err
	}

	// 先在平台侧关门：外部联动可能失败或超时，本地状态不能取决于外部结果
	if u.Status == domain.StatusDeleting {
		return nil, errs.ErrUserStateChanged
	}
	if !u.IsDisabled() {
		if err = s.changeStatus(ctx, u, domain.StatusDisable); err != nil {
			return nil, fmt.Errorf("停用账号失败: %w", err)
		}
	}

	// 凭据版本在状态事务中推进。批量删除会话索引会误伤并发启用后签发的新会话。
	return s.linkage.Disable(ctx, u.Identities, providers), nil
}

func (s *lifecycleService) Enable(ctx context.Context, uid int64) error {
	if err := checkLifecycleScope(ctx); err != nil {
		return err
	}
	u, err := s.repo.FindById(ctx, uid)
	if err != nil {
		return err
	}

	if u.Status == domain.StatusActive {
		return nil
	}
	if u.Status != domain.StatusDisable {
		return errs.ErrUserStateChanged
	}
	if err = s.changeStatus(ctx, u, domain.StatusActive); err != nil {
		return fmt.Errorf("启用账号失败: %w", err)
	}

	return nil
}

func (s *lifecycleService) Delete(ctx context.Context, uid int64) error {
	if err := checkLifecycleScope(ctx); err != nil {
		return err
	}
	if err := checkNotSelf(ctx, uid); err != nil {
		return err
	}
	u, err := s.repo.FindById(ctx, uid)
	if err != nil {
		return err
	}

	// 删除会跨租户抹掉授权与关系，必须先停用确认，避免误操作直接清掉在用账号
	if !u.IsDisabled() {
		return errs.ErrUserNotDisabled
	}
	if u.Status == domain.StatusDisable {
		if err = s.changeStatus(ctx, u, domain.StatusDeleting); err != nil {
			return fmt.Errorf("标记账号删除中失败: %w", err)
		}
	}
	// 删除中状态已阻止凭据使用，Redis 清理可在获取主体锁之前完成。
	if err = sessionx.RevokeAll(ctx, uid); err != nil {
		return err
	}
	return s.repo.WithDeletingUser(ctx, uid, func(txCtx context.Context) error {
		return s.purge(txCtx, u)
	})
}

// BatchDelete 并发执行删除并保留逐账号结果，便于调用方仅对失败项重试。
func (s *lifecycleService) BatchDelete(ctx context.Context, ids []int64) ([]DeleteResult, error) {
	if err := checkLifecycleScope(ctx); err != nil {
		return nil, err
	}
	uniqueIDs := lo.Uniq(ids)
	results := make([]DeleteResult, len(uniqueIDs))
	var eg errgroup.Group
	eg.SetLimit(maxBatchDeleteConcurrency)
	for i, uid := range uniqueIDs {
		idx, id := i, uid
		eg.Go(func() error {
			results[idx] = DeleteResult{UserID: id, Err: s.Delete(ctx, id)}
			return nil
		})
	}
	_ = eg.Wait()
	return results, nil
}

// purge 在同库事务内清理账号与关系，主体删除提交前仍持有行锁。
func (s *lifecycleService) purge(ctx context.Context, u domain.User) error {
	uid := u.ID
	if err := s.groupRepo.RemoveUserFromAllGroups(ctx, uid); err != nil {
		return fmt.Errorf("清除用户组成员关系失败: %w", err)
	}

	if err := s.deptRepo.RemoveUserFromAllDepartments(ctx, uid); err != nil {
		return fmt.Errorf("清除部门成员关系失败: %w", err)
	}

	if err := s.tokenRepo.DeleteByUser(ctx, uid); err != nil {
		return fmt.Errorf("清除个人令牌失败: %w", err)
	}

	if err := s.tenantRepo.RemoveUserFromAllTenants(ctx, uid); err != nil {
		return fmt.Errorf("清除租户入驻契约失败: %w", err)
	}

	if err := s.repo.Purge(ctx, uid); err != nil {
		return fmt.Errorf("删除账号主体失败: %w", err)
	}

	// Casbin 使用独立存储。将操作放在提交前的最后一步，避免清理未完成就允许同名账号重建。
	if err := s.permSvc.RevokeUserAuthorizations(ctx, u.Username); err != nil {
		return fmt.Errorf("撤销账号授权失败: %w", err)
	}
	return nil
}

// checkLifecycleScope 同时检查当前空间与调用者的原始归属，因为账号生命周期操作影响所有租户。
func checkLifecycleScope(ctx context.Context) error {
	if ctxutil.GetTenantID(ctx).Int64() != ctxutil.SystemTenantID ||
		ctxutil.GetOriginTenantID(ctx).Int64() != ctxutil.SystemTenantID {
		return errs.ErrUserLifecycleForbidden
	}
	return nil
}

// checkNotSelf 禁止管理员停用或删除当前登录账号本身。
func checkNotSelf(ctx context.Context, targetUID int64) error {
	if actorID := ctxutil.GetUserID(ctx).Int64(); actorID > 0 && actorID == targetUID {
		return errs.ErrUserSelfOperationForbidden
	}
	return nil
}

// changeStatus 用读取时的版本约束状态变更，并将并发冲突转换为可识别的业务错误。
func (s *lifecycleService) changeStatus(ctx context.Context, u domain.User, to domain.Status) error {
	changed, err := s.repo.CompareAndSetStatus(ctx, u.ID, u.Version, u.Status, to)
	if err != nil {
		return fmt.Errorf("更新账号状态: %w", err)
	}
	if !changed {
		return errs.ErrUserStateChanged
	}
	return nil
}
