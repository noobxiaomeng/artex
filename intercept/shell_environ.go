package intercept

import (
	"strings"

	"mvdan.cc/sh/v3/expand"
)

// shellEnviron 是静态展开用的变量表，变量名区分大小写。
//
// 不用库自带的 expand.ListEnviron：它模拟的是系统环境变量，在 Windows 上会把变量名全部转成
// 大写（库注释：Windows 的环境变量名不区分大小写）。bash 的变量名区分大小写，循环变量 p 被
// 转成 P 之后 $p 就成了未定义，内联命令展开不出来，静态脚本审查只能报「不确定」。
type shellEnviron map[string]expand.Variable

func (e shellEnviron) Get(name string) expand.Variable { return e[name] }

func (e shellEnviron) Each(fn func(name string, vr expand.Variable) bool) {
	for name, vr := range e {
		if !fn(name, vr) {
			return
		}
	}
}

// shellEnvironOf 用 "name=value" 列表建变量表；没有等号的元素忽略（与 ListEnviron 一致）。
func shellEnvironOf(pairs ...string) expand.Environ {
	env := shellEnviron{}
	for _, pair := range pairs {
		if name, value, ok := strings.Cut(pair, "="); ok && name != "" {
			env[name] = expand.Variable{Kind: expand.String, Str: value}
		}
	}
	return env
}
