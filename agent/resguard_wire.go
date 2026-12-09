package agent

import (
	actool "github.com/Autumn-27/norma/tool"
)

// 工具子进程资源上限的宿主接线（K6）。
//
// SDK 只管「怎么量、怎么杀」，阈值由宿主注入：server 在 wireTools 里接上从 settings 表现读的
// 闭包，主程序启动时把同一个闭包装进 SDK。没接线（ResourceLimitsFn == nil）时 SDK 的
// Limits 是零值，整条链 no-op——行为与没有这个功能时一致，这就是彻底回滚的开关。
//
// 与 InstallExecSandbox 同风格：显式调用，不用 init()，用例可以替换。

// ResourceLimitsFn 读当前的资源上限；nil = 不启用。
var ResourceLimitsFn func() actool.Limits

// installResourceLimits 是「往 SDK 装钩子」这一步，用例换成记录器。
var installResourceLimits = actool.SetResourceLimits

// InstallResourceGuard 把宿主的上限源装进 SDK。要在任何会话开始之前调用。
// fn 为 nil 时卸载钩子（SDK 回到零值 no-op）。
func InstallResourceGuard(fn func() actool.Limits) {
	ResourceLimitsFn = fn
	if fn == nil {
		installResourceLimits(nil)
		return
	}
	installResourceLimits(fn)
}

// ResourceLimits 读当前上限；没接线时返回零值（= 不启用）。宿主侧的派生点
// （script 类工具的 Python）用它取同一份阈值，不重复读库。
func ResourceLimits() actool.Limits {
	if ResourceLimitsFn == nil {
		return actool.Limits{}
	}
	return ResourceLimitsFn()
}
