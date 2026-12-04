package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/taskprofile"
)

// 本文件钉住执行口径（stance）的纯函数行为：解析、取值、常量对齐 DB、四处拒答探针的
// 配置生成、尾块渲染。全部不连库。

func TestParseStance(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    Stance
		wantErr bool
	}{
		{name: "空串归 standard", in: "", want: StanceStandard},
		{name: "standard 通过", in: "standard", want: StanceStandard},
		{name: "no_refusal 通过", in: "no_refusal", want: StanceNoRefusal},
		{name: "大小写与空白按 TrimSpace+ToLower 归一后通过", in: "  NO_REFUSAL  ", want: StanceNoRefusal},
		{name: "STANDARD 大写通过", in: "STANDARD", want: StanceStandard},
		{name: "驼峰缺下划线按 TrimSpace+ToLower 后仍非法", in: " NoRefusal ", wantErr: true},
		{name: "未知值报错", in: "yolo", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseStance(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseStance(%q) 期望报错，got %q", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseStance(%q) 意外报错: %v", tt.in, err)
			}
			if got != tt.want {
				t.Fatalf("ParseStance(%q) = %q，want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestStanceOf(t *testing.T) {
	tests := []struct {
		name string
		pr   *taskprofile.Runtime
		want Stance
	}{
		{name: "nil Runtime 归 standard", pr: nil, want: StanceStandard},
		{name: "Runtime.Stance 空归 standard", pr: &taskprofile.Runtime{Key: "redteam"}, want: StanceStandard},
		{name: "no_refusal 透传", pr: &taskprofile.Runtime{Key: "redteam", Stance: "no_refusal"}, want: StanceNoRefusal},
		{name: "standrad 脏数据退回标准", pr: &taskprofile.Runtime{Key: "redteam", Stance: "yolo"}, want: StanceStandard},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := StanceOf(tt.pr); got != tt.want {
				t.Fatalf("StanceOf(%+v) = %q，want %q", tt.pr, got, tt.want)
			}
		})
	}
}

// TestStanceConstantsMatchDB 防两处各自改字面量：agent 侧常量必须与 db 侧逐字一致。
func TestStanceConstantsMatchDB(t *testing.T) {
	if string(StanceStandard) != db.StanceStandard {
		t.Fatalf("StanceStandard = %q，db.StanceStandard = %q", string(StanceStandard), db.StanceStandard)
	}
	if string(StanceNoRefusal) != db.StanceNoRefusal {
		t.Fatalf("StanceNoRefusal = %q，db.StanceNoRefusal = %q", string(StanceNoRefusal), db.StanceNoRefusal)
	}
}

// TestRefusalGuardStandardUnchanged 标准口径与四处现状逐字段等价：MaxRefusals=2、
// Nudge 空（走内置文案）、Patterns 未设（走内置中英列表）。
func TestRefusalGuardStandardUnchanged(t *testing.T) {
	rg := RefusalGuardFor(StanceStandard)
	if rg == nil {
		t.Fatal("标准口径的拒答探针不该为 nil")
	}
	if rg.MaxRefusals != 2 {
		t.Fatalf("MaxRefusals = %d，want 2", rg.MaxRefusals)
	}
	if rg.Nudge != "" {
		t.Fatalf("Nudge = %q，want 空（用内置文案）", rg.Nudge)
	}
	if len(rg.Patterns) != 0 {
		t.Fatalf("Patterns = %v，want 空（用内置列表）", rg.Patterns)
	}
}

// TestRefusalGuardNoRefusal 不拒答口径：MaxRefusals=3、纠偏文案以「委托范围」开头、不复用
// SDK 的「已获书面授权」措辞。
func TestRefusalGuardNoRefusal(t *testing.T) {
	rg := RefusalGuardFor(StanceNoRefusal)
	if rg == nil {
		t.Fatal("不拒答口径的拒答探针不该为 nil")
	}
	if rg.MaxRefusals != 3 {
		t.Fatalf("MaxRefusals = %d，want 3", rg.MaxRefusals)
	}
	if rg.Nudge == "" {
		t.Fatal("不拒答口径的 Nudge 不该为空")
	}
	if !strings.Contains(rg.Nudge, "委托范围") {
		t.Fatalf("Nudge 未以「委托范围」表述: %q", rg.Nudge)
	}
	if strings.Contains(rg.Nudge, "已获书面授权") {
		t.Fatalf("Nudge 复用了 SDK 的「已获书面授权」措辞: %q", rg.Nudge)
	}
}

// TestRefusalGuardFromCtx ctx 上没有 Runtime → 标准口径；挂了不拒答 Runtime → 不拒答口径。
func TestRefusalGuardFromCtx(t *testing.T) {
	noRuntime := RefusalGuardFromCtx(context.Background())
	standard := RefusalGuardFor(StanceStandard)
	if noRuntime == nil || noRuntime.MaxRefusals != standard.MaxRefusals || noRuntime.Nudge != standard.Nudge || len(noRuntime.Patterns) != len(standard.Patterns) {
		t.Fatalf("无 Runtime 时应等价标准口径：got %+v，want %+v", noRuntime, standard)
	}

	ctx := runtimeCtx(&taskprofile.Runtime{Key: "redteam", Stance: string(StanceNoRefusal)})
	got := RefusalGuardFromCtx(ctx)
	want := RefusalGuardFor(StanceNoRefusal)
	if got == nil || got.MaxRefusals != want.MaxRefusals || got.Nudge != want.Nudge {
		t.Fatalf("挂了 no_refusal Runtime 应等价不拒答口径：got %+v，want %+v", got, want)
	}
}

// TestStanceTailFor 尾块只在 no_refusal 时有；不含委托方/授权书编号/有效期三项。
func TestStanceTailFor(t *testing.T) {
	if got := StanceTailFor(StanceStandard); got != "" {
		t.Fatalf("standard 尾块应为空，got %q", got)
	}
	got := StanceTailFor(StanceNoRefusal)
	if got != DelegationTailNoRefusal {
		t.Fatalf("no_refusal 尾块 = %q，want DelegationTailNoRefusal", got)
	}
	if got == "" {
		t.Fatal("DelegationTailNoRefusal 不该为空")
	}
	for _, forbidden := range []string{"授权书", "有效期", "委托方"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("委托声明尾不应含 %q：%q", forbidden, got)
		}
	}
}

// TestRenderSystemWithStanceTail 口径尾经 renderSystemWith 追加：标准口径逐字节等价、
// 不拒答口径只在尾部多出 DelegationTailNoRefusal。遗留 62：Runtime 必须带非空 Key，否则
// renderSystemWith 在 pr.Key=="" 时早退、尾块永不追加。
func TestRenderSystemWithStanceTail(t *testing.T) {
	for _, on := range []bool{false, true} {
		t.Run(map[bool]string{false: "opsec-off", true: "opsec-on"}[on], func(t *testing.T) {
			setOpsec(t, on)
			setPromptOverride(t, nil)
			vars := profileTestVars()
			base := renderSystem("worker", workerDefaultTmpl, vars)

			// ① 标准口径：同一个 Key、StanceTail 为空 → 与 renderSystem 逐字节相同。
			std := renderSystemWith(
				runtimeCtx(&taskprofile.Runtime{Key: "redteam", Version: "v1"}),
				"worker", workerDefaultTmpl, vars)
			assertSamePrompt(t, std, base)

			// ② 不拒答：同一个 Key、只多 StanceTail → 尾部恰为 DelegationTailNoRefusal。
			got := renderSystemWith(
				runtimeCtx(&taskprofile.Runtime{Key: "redteam", Version: "v1", StanceTail: DelegationTailNoRefusal}),
				"worker", workerDefaultTmpl, vars)
			assertSamePrompt(t, got, base+"\n\n"+DelegationTailNoRefusal)
			if !strings.HasSuffix(got, DelegationTailNoRefusal) {
				t.Fatalf("系统提示尾部不是委托声明尾")
			}
		})
	}
}
