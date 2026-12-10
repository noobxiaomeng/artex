package engagement

import (
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

// 内置的 7 个模式要能加载、顺序对、数量对得上调研笔记里的统计（阶段 / 闸门 / 演进）。

func TestLoadBuiltinModes(t *testing.T) {
	set, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, m := range set.List() {
		keys = append(keys, m.Key)
	}
	want := []string{"src", "crowdtest", "code-audit", "greybox", "redteam", "ctf", "compliance"}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("顺序：%v want %v", keys, want)
	}
	// 调研笔记里的统计：阶段数 / 闸门数 / 演进数。
	stats := map[string][3]int{
		"src": {5, 10, 3}, "crowdtest": {4, 7, 3}, "code-audit": {6, 7, 1}, "greybox": {4, 4, 1},
		"redteam": {5, 5, 2}, "ctf": {3, 3, 0}, "compliance": {4, 4, 0},
	}
	// 档位不是通用的模式写在这里；CTF 竞赛 2026-12-10 起绑通用档（老大定：能力边界全开）。
	profiles := map[string]string{"src": "src", "redteam": "redteam"}
	for _, m := range set.List() {
		gates := 0
		for _, st := range m.Stages {
			gates += len(st.Gates)
		}
		if len(m.Stages) != stats[m.Key][0] || gates != stats[m.Key][1] || len(m.Evolutions) != stats[m.Key][2] {
			t.Errorf("%s：阶段 %d / 闸门 %d / 演进 %d，笔记里是 %v", m.Key, len(m.Stages), gates, len(m.Evolutions), stats[m.Key])
		}
		wantProfile, bound := profiles[m.Key]
		if !bound {
			wantProfile = "general"
		}
		if m.Profile != wantProfile {
			t.Errorf("%s 的默认档位：%q want %q", m.Key, m.Profile, wantProfile)
		}
		// 每个写了条件的闸门都已编译。
		for _, st := range m.Stages {
			for _, g := range st.Gates {
				if (g.When != "") != (g.when != nil) {
					t.Errorf("%s/%s：条件 %q 与编译结果不一致", m.Key, g.ID, g.When)
				}
			}
		}
	}
	if _, ok := set.Get(" nope "); ok {
		t.Fatal("不存在的模式不该取到")
	}
	if set.Meta().Boxes["hybrid"] != "白加黑" || BoxLabel("white") != "白盒" || ExposureLabel("aggressive") != "激进" ||
		CategoryLabel("lab") != "靶场竞赛" || BoxLabel("other") != "other" {
		t.Fatalf("中文名：%+v", set.Meta())
	}
}

// TestAutomationDefaultsOn automation 段不写就是全开：除了 CTF 竞赛，别的模式都照旧算资产覆盖度、
// 自动派生会话；没挂模式的任务（nil）也一样。
func TestAutomationDefaultsOn(t *testing.T) {
	set, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range set.List() {
		if m.Key == "ctf" {
			continue
		}
		if !m.CoverageDefault() || !m.AutoReviewEnabled() {
			t.Errorf("%s 没写 automation，覆盖度与自动派生会话都应是开的：%+v", m.Key, m.Automation)
		}
	}
	var none *Mode
	if !none.CoverageDefault() || !none.AutoReviewEnabled() {
		t.Error("没挂模式的任务：覆盖度与自动派生会话都应是开的")
	}
}

// TestCTFModeIsUnlockedAndHandsOff CTF 竞赛模式绑通用档，并且关掉平台的自动化动作：不算资产覆盖度、
// 不自动派生会话（2026-12-10 老大定，任务 #30 复盘 R1 / R9——此前绑的是红队档，一次 benchmark 里
// 复测与报告会话占掉不少席位）。
func TestCTFModeIsUnlockedAndHandsOff(t *testing.T) {
	set, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	ctf, ok := set.Get("ctf")
	if !ok {
		t.Fatal("没有 CTF 竞赛模式")
	}
	if ctf.Profile != "general" {
		t.Errorf("CTF 竞赛的默认档位：%q，want general", ctf.Profile)
	}
	if ctf.CoverageDefault() {
		t.Error("CTF 竞赛建任务默认不算资产覆盖度")
	}
	if ctf.AutoReviewEnabled() {
		t.Error("CTF 竞赛不该自动派生会话")
	}
}

// automation 的每一项都可以单独写：只关覆盖度的模式照旧自动派生会话。
func TestAutomationParsesEachOption(t *testing.T) {
	set, err := loadText(t, map[string]string{"modes/t.yaml": validMode + "automation:\n  coverage: false\n"})
	if err != nil {
		t.Fatal(err)
	}
	m, _ := set.Get("t")
	if m.Automation.Coverage == nil || *m.Automation.Coverage {
		t.Fatalf("coverage: false 没读出来：%+v", m.Automation)
	}
	if m.Automation.AutoReview != nil || !m.AutoReviewEnabled() {
		t.Fatalf("没写 auto_review 就该是开：%+v", m.Automation)
	}
}

const validMode = `key: t
order: 1
name: 测试模式
tagline: 一句话
description: 描述
category: bounty
entry_box: black
target_box: grey
exposure: stealth
profile: general
fit: []
constraints:
- kind: deny
  text: 禁止破坏性操作
deliverables: [报告]
default_goal: 目标
default_description: 描述模板
seed_first_intent: false
stages:
- id: s1
  name: 第一步
  short: 一
  intent: 做事
  box: black
  actions: []
  budget: 100
  deliverables: []
  gates:
  - id: g1
    label: 有资产
    kind: artifact
    manual: false
    when: assets > 0
    criterion: 资产数大于零
evolutions: []
`

func loadText(t *testing.T, files map[string]string) (*Set, error) {
	t.Helper()
	fsys := fstest.MapFS{}
	for name, content := range files {
		fsys[name] = &fstest.MapFile{Data: []byte(content)}
	}
	return load(fsys, []string{"general", "src", "redteam"})
}

const secondStage = `- id: s2
  name: 第二步
  short: 二
  intent: 做事
  box: grey
  actions: []
  budget: 0
  deliverables: []
  gates:
  - id: g2
    label: 有发现
    kind: evidence
    manual: false
    criterion: 有发现
`

const oneEvolution = `evolutions:
- id: e1
  trigger: 触发
  signals: []
  ACTION
  rationale: 理由
`

// withEvolution 在一条合法演进的基础上换掉 to_stage / to_mode 那几行；action 固定是 suggest。
func withEvolution(target string) string {
	body := strings.Replace(oneEvolution, "ACTION", target+"\n  action: suggest", 1)
	return strings.Replace(validMode, "evolutions: []", body, 1)
}

// 定义写错要在加载时就报错，并指出是哪个模式、哪里错了。
func TestLoadRejectsBadDefinitions(t *testing.T) {
	head := strings.SplitN(validMode, "stages:\n", 2)[0]
	cases := []struct {
		name, text, want string
	}{
		{"未知档位", strings.Replace(validMode, "profile: general", "profile: yolo", 1), "档位"},
		{"未知字段不静默丢弃", strings.Replace(validMode, "tagline: 一句话", "tagline: 一句话\ntag_line: 拼错了", 1), "field tag_line not found"},
		{"审批闸门带条件", strings.Replace(validMode, "kind: artifact\n    manual: false\n    when: assets > 0", "kind: approval\n    manual: true\n    when: assets > 0", 1), "不能带数据条件"},
		{"闸门类型未知", strings.Replace(validMode, "kind: artifact", "kind: guess", 1), "类型"},
		{"条件里的未知信号", strings.Replace(validMode, "when: assets > 0", "when: aset > 0", 1), "未知信号"},
		{"计数信号不比较", strings.Replace(validMode, "when: assets > 0", "when: assets", 1), "必须比较"},
		{"布尔信号做比较", strings.Replace(validMode, "when: assets > 0", "when: task_terminal > 0", 1), "不能比较"},
		{"条件写错括号", strings.Replace(validMode, "when: assets > 0", "when: (assets > 0", 1), "缺右括号"},
		{"演进指向不存在的阶段", withEvolution("to_stage: nope"), "不存在的阶段"},
		{"演进既没有阶段也没有模式", withEvolution(""), "to_mode"},
		{"演进两样都写了", withEvolution("to_stage: s1\n  to_mode: t"), "只能有一个"},
		{"演进的 action 未知", strings.Replace(withEvolution("to_stage: s1"), "action: suggest", "action: maybe", 1), "action"},
		{"硬约束的 kind 不合法", strings.Replace(validMode, "kind: deny", "kind: maybe", 1), "kind"},
		{"执行说明引用不存在的档位", strings.Replace(validMode, "evolutions: []", "execution_notes:\n- text: 说明\n  profiles: [nope]\nevolutions: []", 1), "不存在的档位"},
		{"没有阶段", head + "stages: []\nevolutions: []\n", "没有阶段"},
		{"阶段没有闸门", head + "stages:\n- id: s1\n  name: 第一步\n  short: 一\n  intent: 做事\n  box: black\n  actions: []\n  budget: 100\n  deliverables: []\n  gates: []\nevolutions: []\n", "没有闸门"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := loadText(t, map[string]string{"modes/t.yaml": c.text})
			if err == nil {
				t.Fatal("应报错")
			}
			if !strings.Contains(err.Error(), "t.yaml") {
				t.Fatalf("错误里应指出是哪个文件：%v", err)
			}
			// 校验类错误还要指出是哪个模式（YAML 解析错误除外，那时模式还没解出来）。
			if c.want != "field tag_line not found" && !strings.Contains(err.Error(), "t：") {
				t.Fatalf("错误里应指出是哪个模式：%v", err)
			}
			if c.want != "" && !strings.Contains(err.Error(), c.want) {
				t.Fatalf("应报含 %q 的错：%v", c.want, err)
			}
		})
	}
}

func TestLoadStructuralChecks(t *testing.T) {
	// 阶段编号重复。
	dup := strings.Replace(strings.Replace(validMode, "evolutions: []", secondStage+"evolutions: []", 1), "- id: s2", "- id: s1", 1)
	if _, err := loadText(t, map[string]string{"modes/t.yaml": dup}); err == nil || !strings.Contains(err.Error(), "阶段 s1 重复") {
		t.Fatalf("阶段编号重复应报错：%v", err)
	}
	// 闸门编号重复（跨阶段也算）。
	dupGate := strings.Replace(strings.Replace(validMode, "evolutions: []", secondStage+"evolutions: []", 1), "- id: g2", "- id: g1", 1)
	if _, err := loadText(t, map[string]string{"modes/t.yaml": dupGate}); err == nil || !strings.Contains(err.Error(), "闸门 g1 重复") {
		t.Fatalf("闸门编号重复应报错：%v", err)
	}
	// 演进指向别的模式：那个模式不存在。
	if _, err := loadText(t, map[string]string{"modes/t.yaml": withEvolution("to_mode: nope")}); err == nil || !strings.Contains(err.Error(), "不存在的模式 nope") {
		t.Fatalf("演进指向不存在的模式应报错：%v", err)
	}
	other := strings.Replace(strings.Replace(validMode, "key: t", "key: u", 1), "name: 测试模式", "name: 另一个", 1)
	// 两个模式展示顺序相同。
	if _, err := loadText(t, map[string]string{"modes/t.yaml": validMode, "modes/u.yaml": other}); err == nil || !strings.Contains(err.Error(), "展示顺序") {
		t.Fatalf("展示顺序重复应报错：%v", err)
	}
	// 一个模式都没有；YAML 语法错误要指出文件。
	if _, err := loadText(t, map[string]string{}); err == nil {
		t.Fatal("没有模式应报错")
	}
	if _, err := loadText(t, map[string]string{"modes/bad.yaml": "key: [unclosed"}); err == nil || !strings.Contains(err.Error(), "bad.yaml") {
		t.Fatalf("YAML 语法错误应指出文件：%v", err)
	}
	// 好的：演进指向存在的模式能过，按展示顺序排，忽略不是 .yaml 的文件。
	u := strings.Replace(other, "order: 1", "order: 2", 1)
	set, err := loadText(t, map[string]string{"modes/u.yaml": u, "modes/t.yaml": strings.Replace(withEvolution("to_mode: u"), "action: suggest", "action: auto", 1), "modes/notes.txt": "not yaml", "modes/README": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if len(set.List()) != 2 || set.List()[0].Key != "t" || set.List()[1].Key != "u" {
		t.Fatalf("应按展示顺序：%v", set.List())
	}
	uMode, _ := set.Get("u")
	if st, ok := uMode.Stage("s1"); !ok || st.Name != "第一步" {
		t.Fatalf("按编号取阶段：%+v %v", st, ok)
	}
}
