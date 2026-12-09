package agent

import (
	"context"
	"strings"
)

// engagementStatusKey 是「作战阶段状态」在 ctx 上的键：引擎现算一段文字经它带给规划者，
// 与 WithPlannerBudgetLine 同款。agent 核心包不 import engagement——这里只承载不透明字符串。
type engagementStatusKey struct{}

// WithEngagementStatus 把本轮要注入规划者的阶段状态挂到 ctx 上；空白等于没带（原样返回）。
func WithEngagementStatus(ctx context.Context, text string) context.Context {
	if strings.TrimSpace(text) == "" {
		return ctx
	}
	return context.WithValue(ctx, engagementStatusKey{}, text)
}

func engagementStatus(ctx context.Context) string {
	text, _ := ctx.Value(engagementStatusKey{}).(string)
	return text
}
