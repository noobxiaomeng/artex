package guard

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/norma/tool"
)

// TestUnwrapDeferredValid 钉住解包与 SDK（.custom/norma/tool/deferred.go:243-268）
// 逐条对齐：params 字节级保留、缺省补 "{}"、显式 null 原样保留。
func TestUnwrapDeferredValid(t *testing.T) {
	for _, tt := range []struct {
		name       string
		input      string
		wantTool   string
		wantParams string
	}{
		{
			name:       "params 字节级保留",
			input:      `{"tool_name":"mcp__a__b","params":{"x":1}}`,
			wantTool:   "mcp__a__b",
			wantParams: `{"x":1}`,
		},
		{
			name:       "params 键缺省补 {}",
			input:      `{"tool_name":"mcp__a__b"}`,
			wantTool:   "mcp__a__b",
			wantParams: `{}`,
		},
		{
			// SDK 只判 len(params)==0（deferred.go:262-265），显式 null 会原样传给内层工具；
			// 解包若把 null 改成 {} 就与直接调用不一致了。
			name:       "params 显式 null 原样保留",
			input:      `{"tool_name":"mcp__a__b","params":null}`,
			wantTool:   "mcp__a__b",
			wantParams: `null`,
		},
		{
			name:       "其它字段忽略",
			input:      `{"tool_name":"mcp__a__b","params":{"x":1},"extra":true}`,
			wantTool:   "mcp__a__b",
			wantParams: `{"x":1}`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			name, params, err := UnwrapDeferred([]byte(tt.input))
			if err != nil {
				t.Fatalf("UnwrapDeferred(%s) 意外报错: %v", tt.input, err)
			}
			if name != tt.wantTool {
				t.Errorf("tool_name = %q, want %q", name, tt.wantTool)
			}
			if got := string(params); got != tt.wantParams {
				t.Errorf("params = %q, want %q", got, tt.wantParams)
			}
		})
	}

	// 包装名必须等于 SDK 的常量，否则钩子对 MCP/自定义工具的包装调用完全失明。
	if DeferredToolWrapper != tool.ExecuteExtraToolName {
		t.Errorf("DeferredToolWrapper = %q, SDK 的 tool.ExecuteExtraToolName = %q，两边漂移了",
			DeferredToolWrapper, tool.ExecuteExtraToolName)
	}
}

// TestUnwrapDeferredRejectsMalformed 钉住每种非法包装的拒绝理由。
// 空名与自指必须能 errors.Is 出哨兵：自指放任下去会让 SDK 无限递归
// （NewExecuteExtraTool 把包装器自己也注册进了 registry，
// .custom/norma/agentcore/agentcore.go:326-333）。
func TestUnwrapDeferredRejectsMalformed(t *testing.T) {
	for _, tt := range []struct {
		name    string
		input   string
		wantErr error // nil = 只要求 err != nil
		// why 说明该例的失败语义，免得后来者把它归错类。
		why string
	}{
		{
			name:  "不是 JSON",
			input: `not json`,
			why:   "json.Unmarshal 的原样错误",
		},
		{
			// 写成普通 error 的注释是错的：无 tool_name 走的是 SDK 的 == "" 判据
			// （deferred.go:251-253），所以这里返回的正是 ErrDeferredToolNameRequired。
			name:    "空对象没有 tool_name",
			input:   `{}`,
			wantErr: ErrDeferredToolNameRequired,
			why:     "tool_name 缺失按空名处理，与 SDK 的空串判据同判",
		},
		{
			name:  "tool_name 类型错",
			input: `{"tool_name":123}`,
			why:   "json.Unmarshal 的原样错误",
		},
		{
			name:    "tool_name 空串",
			input:   `{"tool_name":""}`,
			wantErr: ErrDeferredToolNameRequired,
			why:     "SDK 对空名报 unknown tool，钩子先拦",
		},
		{
			name:    "自指",
			input:   `{"tool_name":"ExecuteExtraTool"}`,
			wantErr: ErrDeferredSelfReference,
			why:     "包装器调用自己会无限递归，钩子是唯一拦截点",
		},
		{
			name:    "自指带 params",
			input:   `{"tool_name":"ExecuteExtraTool","params":{}}`,
			wantErr: ErrDeferredSelfReference,
			why:     "params 不影响自指判定",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			name, params, err := UnwrapDeferred([]byte(tt.input))
			if err == nil {
				t.Fatalf("UnwrapDeferred(%s) 应报错，实际 name=%q params=%q", tt.input, name, params)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("UnwrapDeferred(%s) 错 = %v, want errors.Is %v（%s）", tt.input, err, tt.wantErr, tt.why)
			}
			if name != "" || params != nil {
				t.Errorf("出错时不应返回半成品：name=%q params=%q", name, params)
			}
		})
	}
}

// TestPreToolUseDeferredSelfReferenceBlocks 证明包装校验在 applyIntercept 之前：
// 这里用的是没有任何 interceptor 的 New()，规则层根本不存在，非法包装也必须被拦。
func TestPreToolUseDeferredSelfReferenceBlocks(t *testing.T) {
	g := New()
	ctx := context.Background()
	for _, in := range []string{
		`not json`,
		`{"tool_name":""}`,
		`{"tool_name":"ExecuteExtraTool"}`,
	} {
		blocked, msg, _ := g.Hooks().PreToolUse(ctx, DeferredToolWrapper, []byte(in))
		if !blocked {
			t.Errorf("非法包装 %s 应被 block，实际放行", in)
		}
		if msg == "" {
			t.Errorf("非法包装 %s 被 block 但 msg 为空，模型看不到原因", in)
		}
	}
}

// TestPreToolUseDeferredPassthroughNoInterceptor 钉住「无规则层时不改变 SDK 行为」，
// 以及审计落点：合法包装不额外记一行包装器，记的是内层名（历史页要看真正被调用的工具）。
func TestPreToolUseDeferredPassthroughNoInterceptor(t *testing.T) {
	g := New()
	blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), DeferredToolWrapper,
		[]byte(`{"tool_name":"mcp__a__b","params":{"x":1}}`))
	if blocked {
		t.Fatalf("无 interceptor 时合法包装不应被拦，msg=%q", msg)
	}
	audit := g.Audit()
	if len(audit) == 0 {
		t.Fatal("审计应有记录")
	}
	if last := audit[len(audit)-1].Tool; last != "mcp__a__b" {
		t.Errorf("审计最后一条 Tool = %q, want 内层名 mcp__a__b", last)
	}
	for _, e := range audit {
		if e.Tool == DeferredToolWrapper {
			t.Errorf("合法包装不应额外记一行包装器，审计出现 %+v", e)
		}
	}
}
