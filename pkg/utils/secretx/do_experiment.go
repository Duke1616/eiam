//go:build goexperiment.runtimesecret

package secretx

import "runtime/secret"

// Do 在擦除保护区内执行 f：f 调用树占用的寄存器与栈在返回前清零，
// 其堆分配在失去引用后由 GC 清零。结果经调用方帧上的变量带出，不受擦除影响。
func Do[T any](f func() T) T {
	var result T
	secret.Do(func() { result = f() })
	return result
}
