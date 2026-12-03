package discovery

import (
	"github.com/Duke1616/eiam/internal/web/user"
	"github.com/ecodeclub/ginx"
)

// 资产发现错误码规范：4060xxx

var (
	ErrUnauthorized    = user.ErrUnauthorized
	ErrUnauthenticated = user.ErrUnauthenticated

	ErrInvalidService        = ginx.Result{Code: 4060001, Msg: "service 字段不能为空"}
	ErrSyncFailed            = ginx.Result{Code: 4060002, Msg: "资产报备失败"}
	ErrInvalidToken          = ginx.Result{Code: 4060003, Msg: "微服务资产上报鉴权失败：无效的通信凭据"}
	ErrServiceMismatch       = ginx.Result{Code: 4060004, Msg: "微服务资产上报鉴权失败：通信令牌与上报服务标识不匹配"}
	ErrRegisterServiceFailed = ginx.Result{Code: 4060005, Msg: "注册外部服务失败"}
	ErrUpdateServiceFailed   = ginx.Result{Code: 4060006, Msg: "更新外部服务失败"}
	ErrDeleteServiceFailed   = ginx.Result{Code: 4060007, Msg: "删除外部服务失败"}
	ErrGenerateTokenFailed   = ginx.Result{Code: 4060008, Msg: "生成服务发现令牌失败"}
	ErrListServicesFailed    = ginx.Result{Code: 4060009, Msg: "查询服务目录失败"}
)
