//go:build !goexperiment.runtimesecret

// Package secretx 屏蔽 runtime/secret 的实验开关差异，调用方无需感知构建配置。
package secretx

// Do 执行 f 并返回其结果。未启用 GOEXPERIMENT=runtimesecret 时与直接调用 f 等价。
func Do[T any](f func() T) T {
	return f()
}
