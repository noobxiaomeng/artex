package taskprofile

import (
	"context"
	"slices"
)

// Runtime 是档位在运行期的唯一载体：判定字段加装配期字段。
// 它由快照（ParseSnapshot → RuntimeFromDefinition）构造，不受内嵌 yaml 改版影响。
// 缓存里的 *Runtime 是不可变对象，谁都不许改写；需要变更时用一份拷贝。
type Runtime struct {
	Key             string
	Version         string
	Variant         string
	PromptTail      string
	Stance          string
	StanceTail      string
	SwitchNotice    string
	LowSeverityGate bool

	Rules    Rules
	Approval Approval
	Scope    Scope

	DisabledTools  []string
	DisabledSkills []string
	DisabledMCP    []string
	// PocVisibleCategories 是本档位能检索、也能写入的 PoC 类别；没配置（3.3 之前的快照）= 不限。
	PocVisibleCategories []string
}

// RuntimeFromDefinition 逐字段拷贝定义，切片一律深拷。
func RuntimeFromDefinition(d *Definition) *Runtime {
	if d == nil {
		return nil
	}
	scope := d.Scope
	scope.ExemptDomains = cloneStrings(d.Scope.ExemptDomains)
	return &Runtime{
		Key:                  d.Key,
		Version:              d.Version,
		Variant:              d.Prompt.Variant,
		PromptTail:           d.Prompt.Tail,
		LowSeverityGate:      d.LowSeverityGate,
		Rules:                d.Rules,
		Approval:             d.Approval,
		Scope:                scope,
		DisabledTools:        cloneStrings(d.Tools.DisabledTools),
		DisabledSkills:       cloneStrings(d.Tools.DisabledSkills),
		DisabledMCP:          cloneStrings(d.Tools.DisabledMCP),
		PocVisibleCategories: cloneStrings(d.Poc.VisibleCategories),
	}
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	// make+copy 而非 append([]string(nil), …)：后者会把「非 nil 的空切片」压成 nil，
	// yaml 里的 `[]` 解析成的是非 nil 空切片，必须原样保留形状。
	out := make([]string, len(in))
	copy(out, in)
	return out
}

type ctxKey struct{}

// WithRuntime 把档位运行时挂到 ctx 上。r 为 nil 时等价于不挂。
func WithRuntime(ctx context.Context, r *Runtime) context.Context {
	if r == nil {
		return ctx
	}
	return context.WithValue(ctx, ctxKey{}, r)
}

// RuntimeFrom 取 ctx 上的档位运行时；没挂返回 nil。
func RuntimeFrom(ctx context.Context) *Runtime {
	if ctx == nil {
		return nil
	}
	r, _ := ctx.Value(ctxKey{}).(*Runtime)
	return r
}

// PocCategoryVisible 报告本档位能不能检索、写入这一类 PoC。
//
// 没挂档位、档位没配置类别（3.3 之前的快照）、或者条目未分类时都不限：类别只用来把「利用类」挡在
// 配置里没有它的档位（现在是 SRC 档）之外，不是把没配置的档位锁成什么都看不到。检索与写入两个方向都调它，口径只有这一处。
func (r *Runtime) PocCategoryVisible(category string) bool {
	unrestricted := r == nil || category == "" || len(r.PocVisibleCategories) == 0
	return unrestricted || slices.Contains(r.PocVisibleCategories, category)
}
