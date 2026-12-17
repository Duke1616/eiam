package sessionx

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"time"

	"github.com/ecodeclub/ginx"
	"github.com/ecodeclub/ginx/session"
	"github.com/gin-gonic/gin"
)

var errCredentialLookupMissing = errors.New("账号凭据版本查询器未装配")

// ErrVersionChanged 身份验证阶段与会话签发之间凭据版本已发生变更
var ErrVersionChanged = errors.New("账号凭据版本已变化")

var errTrackerMissing = errors.New("会话活跃索引未装配，拒绝签发或放行无法吊销的会话")

// ErrAccountUnavailable 账号已停用或已注销，需终止会话并要求重新认证
var ErrAccountUnavailable = errors.New("账号已停用或不存在")

// Issue 签发会话并登记进活跃索引。
// 签发前核对身份验证阶段的版本，避免在身份验证与签发之间发生的撤销被遗漏。
// 索引登记失败时返回错误，因为受保护入口要求会话已登记。
func Issue(ctx *ginx.Context, uid, expectedVersion int64, jwtData map[string]string, sessData map[string]any) (session.Session, error) {
	tracker := DefaultTracker()
	if tracker == nil {
		return nil, errTrackerMissing
	}
	version, err := currentVersion(requestContext(ctx), uid)
	if err != nil {
		return nil, fmt.Errorf("校验账号凭据版本: %w", err)
	}
	if version != expectedVersion {
		return nil, ErrVersionChanged
	}
	jwtData = maps.Clone(jwtData)
	if jwtData == nil {
		jwtData = make(map[string]string)
	}
	jwtData["version"] = strconv.FormatInt(version, 10)

	sess, err := session.NewSessionBuilder(ctx, uid).SetJwtData(jwtData).SetSessData(sessData).Build()
	if err != nil {
		return nil, fmt.Errorf("签发会话: %w", err)
	}

	claims := sess.Claims()
	if err = tracker.Track(requestContext(ctx), claims.Uid, claims.SSID); err != nil {
		return nil, fmt.Errorf("登记会话索引失败: %w", err)
	}

	return sess, nil
}

// Destroy 先吊销活跃索引，保证吊销失败时客户端可带原凭据重试。
func Destroy(ctx *ginx.Context) error {
	if ctx == nil {
		return nil
	}
	sess, err := session.Get(ctx)
	if err != nil || sess == nil {
		return session.DefaultProvider().Destroy(ctx)
	}
	return destroyTracked(ctx, sess)
}

func destroyTracked(ctx *ginx.Context, sess session.Session) error {
	tracker := DefaultTracker()
	if tracker == nil {
		return errTrackerMissing
	}
	claims := sess.Claims()
	if err := tracker.Revoke(requestContext(ctx), claims.Uid, claims.SSID); err != nil {
		return fmt.Errorf("吊销会话索引失败: %w", err)
	}
	if err := session.DefaultProvider().Destroy(ctx); err != nil {
		return fmt.Errorf("清理会话凭据: %w", err)
	}
	return nil
}

// DestroyGin 允许公开登出端点重复调用，已无有效凭据时可直接完成登出。
func DestroyGin(c *gin.Context) error {
	if c == nil {
		return nil
	}
	ctx := &ginx.Context{Context: c}
	sess, err := session.Get(ctx)
	if err != nil || sess == nil {
		return nil
	}
	return destroyTracked(ctx, sess)
}

// RevokeAll 吊销指定用户的全部会话，供永久删除账号时清理会话索引
func RevokeAll(ctx context.Context, uid int64) error {
	tracker := DefaultTracker()
	if tracker == nil {
		return errTrackerMissing
	}
	if err := tracker.RevokeAll(ctx, uid); err != nil {
		return fmt.Errorf("吊销用户全部会话失败: %w", err)
	}
	return nil
}

// Authenticate 在签发续期凭据前校验账号与活跃索引，并延长仍有效的索引。
func Authenticate(provider session.Provider, renewThreshold time.Duration) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := &ginx.Context{Context: c}
		sess, err := provider.Get(ctx)
		if err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		tracker := DefaultTracker()
		if tracker == nil {
			c.AbortWithStatus(http.StatusServiceUnavailable)
			return
		}
		alive, err := isAlive(c.Request.Context(), sess, tracker)
		if err != nil {
			if errors.Is(err, ErrAccountUnavailable) {
				c.AbortWithStatus(http.StatusUnauthorized)
				return
			}
			// DB/Redis 瞬时查询失败返回 503，避免误踢全站在线用户
			c.AbortWithStatus(http.StatusServiceUnavailable)
			return
		}
		if !alive {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		claims := sess.Claims()
		if time.Until(time.UnixMilli(claims.Expiration)) < renewThreshold {
			extended, err := tracker.Extend(c.Request.Context(), claims.Uid, claims.SSID)
			if err != nil {
				c.AbortWithStatus(http.StatusServiceUnavailable)
				return
			}
			if !extended {
				c.AbortWithStatus(http.StatusUnauthorized)
				return
			}
			if err = provider.RenewAccessToken(ctx); err != nil {
				c.AbortWithStatus(http.StatusServiceUnavailable)
				return
			}
		}
		c.Set(session.CtxSessionKey, sess)
		c.Next()
	}
}

// CheckAlive 校验会话是否仍在活跃索引中。
// 必须挂在 session.CheckLoginMiddleware 之后：JWT 验签只能证明 token 出自本系统，
// 无法证明它没有在登出、停用或删除时被吊销。
func CheckAlive() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		sess, ok := ctx.Get(session.CtxSessionKey)
		if !ok {
			ctx.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		s, ok := sess.(session.Session)
		if !ok {
			ctx.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		tracker := DefaultTracker()
		if tracker == nil {
			ctx.AbortWithStatus(http.StatusInternalServerError)
			return
		}

		alive, err := isAlive(ctx.Request.Context(), s, tracker)
		if err != nil || !alive {
			ctx.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		ctx.Next()
	}
}

// IsAlive 判断会话是否仍在活跃索引中。
// 公开路由（如 IdP 的 SSO 授票端点）不经过 CheckAlive，必须显式复用该校验，
// 否则被吊销的 token 仍可换取第三方应用凭据。
func IsAlive(ctx context.Context, sess session.Session) bool {
	if sess == nil {
		return false
	}

	tracker := DefaultTracker()
	if tracker == nil {
		return false
	}

	alive, err := isAlive(ctx, sess, tracker)
	return err == nil && alive
}

func isAlive(ctx context.Context, sess session.Session, tracker Tracker) (bool, error) {
	claims := sess.Claims()
	alive, err := tracker.Alive(ctx, claims.Uid, claims.SSID)
	if err != nil {
		return false, err
	}
	if !alive {
		return false, nil
	}
	version, err := currentVersion(ctx, claims.Uid)
	if err != nil {
		return false, err
	}
	return version == Version(claims), nil
}

// Version 从会话声明读取版本，缺少版本或格式错误时拒绝放行。
func Version(claims session.Claims) int64 {
	raw := claims.Data["version"]
	version, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || version < 0 {
		return -1
	}
	return version
}

func requestContext(ctx *ginx.Context) context.Context {
	if ctx.Request != nil {
		return ctx.Request.Context()
	}
	return context.Background()
}
