package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/taskprofile"
)

// fixedNow 固定 {{.Now}}：nowStr() 取 time.Now()，跨秒边界会让「逐字节等价」的两次渲染
// 必然不等，测试因此 flaky。
const fixedNow = "2026-11-25 10:00:00 CST"

func profileTestVars() WorkerVars {
	return WorkerVars{ProxyAddr: "127.0.0.1:8080", DataDir: "/data", Now: fixedNow}
}

// setOpsec 把全局 opsec 开关固定成 on/off，用例结束恢复原值。
func setOpsec(t *testing.T, on bool) {
	t.Helper()
	prev := OpsecEnabled
	t.Cleanup(func() { OpsecEnabled = prev })
	OpsecEnabled = func() bool { return on }
}

// setPromptOverride 装一份测试用的提示词覆盖表，用例结束恢复原值。
func setPromptOverride(t *testing.T, fn func(string) (string, bool)) {
	t.Helper()
	prev := PromptOverride
	t.Cleanup(func() { PromptOverride = prev })
	PromptOverride = fn
}

func runtimeCtx(rt *taskprofile.Runtime) context.Context {
	return taskprofile.WithRuntime(context.Background(), rt)
}

// firstDiff 返回两个串第一个不同字节的下标，便于定位而不打印整段提示词。
func firstDiff(a, b string) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return n
}

func assertSamePrompt(t *testing.T, got, want string) {
	t.Helper()
	if got == want {
		return
	}
	t.Fatalf("系统提示不逐字节相同：got %d 字节，want %d 字节，首个差异在字节 %d",
		len(got), len(want), firstDiff(got, want))
}

// TestRenderSystemWithNoRuntimeIsByteIdentical 评审关注点 1：ctx 没挂 Runtime 的老任务
// 必须走 renderSystem 的原始路径，opsec 开/关两态都逐字节相同。
func TestRenderSystemWithNoRuntimeIsByteIdentical(t *testing.T) {
	for _, on := range []bool{false, true} {
		t.Run(map[bool]string{false: "opsec-off", true: "opsec-on"}[on], func(t *testing.T) {
			setOpsec(t, on)
			setPromptOverride(t, nil)
			vars := profileTestVars()
			got := renderSystemWith(context.Background(), "worker", workerDefaultTmpl, vars)
			want := renderSystem("worker", workerDefaultTmpl, vars)
			assertSamePrompt(t, got, want)
		})
	}
}

// TestRenderSystemWithEmptyKeyRuntimeIsByteIdentical Runtime.Key=="" 与「没挂 Runtime」
// 同一条自然路径（第一个 return），不能走进变体/尾部拼接。
func TestRenderSystemWithEmptyKeyRuntimeIsByteIdentical(t *testing.T) {
	for _, on := range []bool{false, true} {
		t.Run(map[bool]string{false: "opsec-off", true: "opsec-on"}[on], func(t *testing.T) {
			setOpsec(t, on)
			setPromptOverride(t, nil)
			vars := profileTestVars()
			// 字段故意塞满：Key 为空时一律不生效，输出仍必须与原路径一致。
			ctx := runtimeCtx(&taskprofile.Runtime{
				Variant:      "redteam",
				PromptTail:   "不该出现的尾部",
				StanceTail:   "不该出现的口径",
				SwitchNotice: "不该出现的告知",
			})
			got := renderSystemWith(ctx, "worker", workerDefaultTmpl, vars)
			want := renderSystem("worker", workerDefaultTmpl, vars)
			assertSamePrompt(t, got, want)
		})
	}
}

// TestRenderSystemWithGeneralRuntimeIsByteIdentical 通用档且四个字段全空时输出与
// renderSystem 逐字节相同（不给 general 加「显式匹配才走原路径」的特判）。
func TestRenderSystemWithGeneralRuntimeIsByteIdentical(t *testing.T) {
	for _, on := range []bool{false, true} {
		t.Run(map[bool]string{false: "opsec-off", true: "opsec-on"}[on], func(t *testing.T) {
			setOpsec(t, on)
			setPromptOverride(t, nil)
			vars := profileTestVars()
			// Version 非空不影响等价性：判定只看变体/尾部四个字段。
			ctx := runtimeCtx(&taskprofile.Runtime{Key: "general", Version: "2026-11-25.1"})
			got := renderSystemWith(ctx, "worker", workerDefaultTmpl, vars)
			want := renderSystem("worker", workerDefaultTmpl, vars)
			assertSamePrompt(t, got, want)
		})
	}
}

// TestRenderSystemWithVariantKeepsOpsec 变体命中路径必须显式补 opsec 尾：照抄
// panda0x123 的 renderSystemVariant（命中即裸 return）会让 DB 正文以外的固定尾丢掉。
func TestRenderSystemWithVariantKeepsOpsec(t *testing.T) {
	setOpsec(t, true)
	setPromptOverride(t, func(k string) (string, bool) {
		if k == "worker.redteam" {
			return "红队变体正文", true
		}
		return "", false
	})
	ctx := runtimeCtx(&taskprofile.Runtime{Key: "redteam", Version: "v1", Variant: "redteam"})
	got := renderSystemWith(ctx, "worker", workerDefaultTmpl, profileTestVars())
	if !strings.Contains(got, "红队变体正文") {
		t.Fatalf("变体正文未命中：%q", got)
	}
	if !strings.HasSuffix(got, opsecPromptBlock) {
		t.Fatal("变体命中后丢了代码固定尾 opsecPromptBlock")
	}
}

// TestRenderSystemWithVariantEqualsOverridePath 三个尾字段全空时，变体输出必须等于
// 「把同一模板挂到 PromptOverride(agentKey)」后 renderSystem 的输出——变体不另立一套尾链，
// 两条路径一旦漂移（比如变体分支忘了 opsec）这里就红。
func TestRenderSystemWithVariantEqualsOverridePath(t *testing.T) {
	setOpsec(t, true)
	const tmpl = "变体正文：{{.DataDir}}"
	setPromptOverride(t, func(k string) (string, bool) {
		if k == "worker.redteam" || k == "worker" {
			return tmpl, true
		}
		return "", false
	})
	vars := profileTestVars()
	ctx := runtimeCtx(&taskprofile.Runtime{Key: "redteam", Version: "v1", Variant: "redteam"})
	got := renderSystemWith(ctx, "worker", workerDefaultTmpl, vars)
	want := renderSystem("worker", workerDefaultTmpl, vars)
	assertSamePrompt(t, got, want)
}

// TestRenderSystemWithProfileTail 红队尾块追加在正文（含 opsec 尾）之后。
func TestRenderSystemWithProfileTail(t *testing.T) {
	setOpsec(t, true)
	setPromptOverride(t, nil)
	const tail = "【红队条令】只在已登记范围内行动。"
	vars := profileTestVars()
	ctx := runtimeCtx(&taskprofile.Runtime{Key: "redteam", Version: "v1", Variant: "redteam", PromptTail: tail})
	got := renderSystemWith(ctx, "worker", workerDefaultTmpl, vars)
	want := renderSystem("worker", workerDefaultTmpl, vars) + "\n\n" + tail
	assertSamePrompt(t, got, want)
	if !strings.HasSuffix(got, tail) {
		t.Fatalf("尾块不是最后一个块：%q", got[len(got)-40:])
	}
}

// TestRenderSystemWithProfileTailSurvivesDBBodyEdit DB 正文被改成任意短句（甚至不含任何
// 尾部）后，输出仍以 PromptTail 结尾且仍含 opsecPromptBlock——正文可编辑，尾块删不掉。
func TestRenderSystemWithProfileTailSurvivesDBBodyEdit(t *testing.T) {
	setOpsec(t, true)
	setPromptOverride(t, func(k string) (string, bool) {
		if k == "worker" {
			return "随手指令", true
		}
		return "", false
	})
	const tail = "【红队条令】只在已登记范围内行动。"
	ctx := runtimeCtx(&taskprofile.Runtime{Key: "redteam", Version: "v1", PromptTail: tail})
	got := renderSystemWith(ctx, "worker", workerDefaultTmpl, profileTestVars())
	if !strings.HasPrefix(got, "随手指令") {
		t.Fatalf("DB 正文未被采用：%q", got)
	}
	if !strings.Contains(got, opsecPromptBlock) {
		t.Fatal("改 DB 正文后 opsec 固定尾丢了")
	}
	if !strings.HasSuffix(got, tail) {
		t.Fatal("改 DB 正文后红队尾块丢了")
	}
}

// TestRenderSystemWithTailOrder 尾块顺序固定 PromptTail → StanceTail → SwitchNotice，
// 空项不产生多余空行。
func TestRenderSystemWithTailOrder(t *testing.T) {
	setOpsec(t, false)
	setPromptOverride(t, nil)
	vars := profileTestVars()
	body := renderSystem("worker", workerDefaultTmpl, vars)

	full := renderSystemWith(runtimeCtx(&taskprofile.Runtime{
		Key: "redteam", PromptTail: "A", StanceTail: "B", SwitchNotice: "C",
	}), "worker", workerDefaultTmpl, vars)
	assertSamePrompt(t, full, body+"\n\nA\n\nB\n\nC")

	gapped := renderSystemWith(runtimeCtx(&taskprofile.Runtime{
		Key: "redteam", PromptTail: "A", SwitchNotice: "C",
	}), "worker", workerDefaultTmpl, vars)
	assertSamePrompt(t, gapped, body+"\n\nA\n\nC")

	onlyNotice := renderSystemWith(runtimeCtx(&taskprofile.Runtime{
		Key: "redteam", SwitchNotice: "C",
	}), "worker", workerDefaultTmpl, vars)
	assertSamePrompt(t, onlyNotice, body+"\n\nC")
}

// TestRenderSystemWithVariantKey 变体按「agentKey+"."+Variant」查覆盖表，别的前缀不命中。
func TestRenderSystemWithVariantKey(t *testing.T) {
	setOpsec(t, false) // 关掉 opsec 后变体输出就是模板结果，便于精确断言
	setPromptOverride(t, func(k string) (string, bool) {
		if k == "worker.redteam" {
			return "命中变体", true
		}
		return "不该命中", true
	})
	ctx := runtimeCtx(&taskprofile.Runtime{Key: "redteam", Variant: "redteam"})
	got := renderSystemWith(ctx, "worker", workerDefaultTmpl, profileTestVars())
	if got != "命中变体" {
		t.Fatalf("变体 key 查找错误：%q", got)
	}
}

// TestRenderSystemWithVariantFallsBackOnBadTemplate 变体模板引用目录外变量 → 渲染失败 →
// 退回 renderSystem 的结果（仍带 opsec 尾），绝不交出半渲染的提示词。
func TestRenderSystemWithVariantFallsBackOnBadTemplate(t *testing.T) {
	setOpsec(t, true)
	setPromptOverride(t, func(k string) (string, bool) {
		if k == "worker.redteam" {
			return "引用了不存在的变量：{{.Bogus}}", true
		}
		return "", false
	})
	vars := profileTestVars()
	ctx := runtimeCtx(&taskprofile.Runtime{Key: "redteam", Variant: "redteam"})
	got := renderSystemWith(ctx, "worker", workerDefaultTmpl, vars)
	want := renderSystem("worker", workerDefaultTmpl, vars)
	assertSamePrompt(t, got, want)
	if strings.Contains(got, "引用了不存在的变量") {
		t.Fatal("坏模板被当成了变体正文")
	}
	if !strings.HasSuffix(got, opsecPromptBlock) {
		t.Fatal("回退路径丢了 opsec 固定尾")
	}
}
