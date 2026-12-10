package engagement

import (
	"reflect"
	"strings"
	"testing"
)

func TestBrief(t *testing.T) {
	set, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	src, _ := set.Get("src")

	// 段落的次序与同事那版一致；第一段带标记，AppendBrief 靠它判断要不要再追加。
	for _, want := range []string{
		BriefMarker + "SRC 漏洞挖掘（纯黑盒 → 白加黑，暴露强度：隐蔽）",
		"【阶段路线】\n1. 清单解析与队列建立（纯黑盒）— 读取 url.txt",
		"【阶段闸门】未满足闸门不得进入下一阶段：\n- 清单解析与队列建立：清单已读取并统计：已读取 url.txt，记录原始行数",
		"【硬约束】\n- 以描述中附带的 url.txt 为唯一作业对象",
		"【交付物】URL 测试结果表（每个 URL 的结论）、可复现漏洞报告（请求/响应）、修复建议",
		"【执行纪律】\n- url.txt 的绝对路径",
		"【演进规则】\n- 当「某个 URL 发现 .git / 备份文件 / 源码泄露」时，转入「源码审计」模式，盒型切换为白盒",
		"- 当「某个 URL 获得命令执行 / 上传成功拿到 shell」时，转入阶段「逐 URL 漏洞验证」，盒型切换为灰盒",
	} {
		brief := set.Brief(src, "src")
		if !strings.Contains(brief, want) {
			t.Errorf("简报里应有 %q：\n%s", want, brief)
		}
	}
	brief := set.Brief(src, "src")
	if i, j := strings.Index(brief, "【阶段路线】"), strings.Index(brief, "【演进规则】"); i < 0 || j < i || strings.HasSuffix(brief, "\n") {
		t.Fatalf("简报结构不对：\n%q", brief)
	}

	// 「目标自己泄露的源码」那条只在红队档出现；公开源码那条所有档位都有。
	for _, profile := range []string{"src", "general"} {
		b := set.Brief(src, profile)
		if strings.Contains(b, "目标自己泄露的源码") || !strings.Contains(b, "GitHub 公开仓库克隆") {
			t.Errorf("%s 档的简报不应带「目标泄露的源码」：\n%s", profile, b)
		}
	}
	if b := set.Brief(src, "redteam"); !strings.Contains(b, "目标自己泄露的源码") || !strings.Contains(b, "GitHub 公开仓库克隆") {
		t.Errorf("红队档的简报两条都要有：\n%s", b)
	}
	// 11 条里有一条是我方补的「意图标记」（分诊意图的 summary 以「【分诊】」起头），所有档位都带。
	if notes := src.NotesFor("general"); len(notes) != 11 {
		t.Errorf("通用档的执行说明条数：%d", len(notes))
	}
	if notes := src.NotesFor("redteam"); len(notes) != 12 {
		t.Errorf("红队档的执行说明条数：%d", len(notes))
	}
	if b := set.Brief(src, "general"); !strings.Contains(b, TriageMarker) || !strings.Contains(b, "含协议") {
		t.Errorf("SRC 简报应告诉 planner 怎么标记分诊意图、验证意图里写完整地址：\n%s", b)
	}
	// 「SRC分诊完成」这个标记两头共用：简报叫模型记一条 summary 含它的事实，进度推导按同一个常量判
	// 「有效 URL 已完成分类」这道闸门。简报里少了它，这道闸门就只能人工过。
	for _, profile := range []string{"general", "src", "redteam"} {
		if b := set.Brief(src, profile); !strings.Contains(b, SRCTriageDoneMarker) {
			t.Errorf("%s 档的简报应带「%s」这个标记：\n%s", profile, SRCTriageDoneMarker, b)
		}
	}

	// 禁止类硬约束才进任务约束；路线、种子意图。
	if got := src.DenyConstraints(); len(got) != 3 || !strings.HasPrefix(got[0], "禁止跨 URL 批量发送") {
		t.Errorf("src 的禁止类约束：%v", got)
	}
	audit, _ := set.Get("code-audit")
	if got := audit.DenyConstraints(); len(got) != 2 || got[0] != "源码与数据不得外传，禁止提交到公网仓库" {
		t.Errorf("code-audit 的禁止类约束：%v", got)
	}
	if got := src.Route(); got != "清单(黑盒) → 分诊(黑盒) → 定向侦察(黑盒) → 逐条验证(黑盒) → 汇总(白+黑)" {
		t.Errorf("路线：%q", got)
	}
	if !strings.HasPrefix(src.SeedIntent(), "【分诊】读取任务描述里附带的 url.txt") || !strings.HasPrefix(audit.SeedIntent(), "确认并获取源码（公开仓库或任务附带的源码目录）") {
		t.Errorf("第一阶段第一步：%q / %q", src.SeedIntent(), audit.SeedIntent())
	}
	// 没有第一阶段第一步的模式回落默认种子意图；只有 CTF 默认开种子意图。
	redteam, _ := set.Get("redteam")
	if redteam.SeedIntent() != "" {
		t.Errorf("红队模式没有第一阶段第一步：%q", redteam.SeedIntent())
	}
	ctf, _ := set.Get("ctf")
	if !ctf.SeedFirstIntent || redteam.SeedFirstIntent || src.SeedFirstIntent {
		t.Errorf("只有 CTF 默认开种子意图：ctf=%v redteam=%v src=%v", ctf.SeedFirstIntent, redteam.SeedFirstIntent, src.SeedFirstIntent)
	}
	if !src.URLList || ctf.URLList {
		t.Errorf("SRC 以 URL 清单为作业对象：%v %v", src.URLList, ctf.URLList)
	}
}

// TestCTFBriefCarriesDiscipline CTF 简报带竞赛纪律（2026-12-10 老大定，任务 #30 复盘 R4 / R8 / R10）：
// 先拉清单按分值派单题意图、不派等席位的意图、一条意图一道题、限时换题、flag 判对就收、writeup 放最后、
// kill_work 之前先看执行者的轨迹。
func TestCTFBriefCarriesDiscipline(t *testing.T) {
	set, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	ctf, _ := set.Get("ctf")
	brief := set.Brief(ctf, "general")
	for _, want := range []string{
		"题目清单", "分值从高到低", "并发上限", "不要派等待席位的意图",
		"一条意图只做一道题", "45 分钟", "同一题最多接棒两次", "关闭题目容器",
		"flag 判对", "writeup 放到最后", "kill_work", "get_task_worker_trace",
	} {
		if !strings.Contains(brief, want) {
			t.Errorf("CTF 简报里应有 %q：\n%s", want, brief)
		}
	}
	if !strings.Contains(brief, "【执行纪律】") {
		t.Errorf("竞赛纪律要落在执行纪律一节里：\n%s", brief)
	}
}

func TestBriefEveryModeRendersAllSections(t *testing.T) {
	set, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, m := range set.List() {
		brief := set.Brief(m, m.Profile)
		for _, section := range []string{BriefMarker, "【阶段路线】", "【阶段闸门】", "【硬约束】", "【交付物】"} {
			if !strings.Contains(brief, section) {
				t.Errorf("%s 的简报缺 %s", m.Key, section)
			}
		}
		// 每个阶段都出现在路线里；每条演进都出现。
		for _, st := range m.Stages {
			if !strings.Contains(brief, st.Name+"（") {
				t.Errorf("%s 的简报缺阶段 %s", m.Key, st.Name)
			}
		}
		for _, e := range m.Evolutions {
			if !strings.Contains(brief, "当「"+e.Trigger+"」时") {
				t.Errorf("%s 的简报缺演进 %s", m.Key, e.ID)
			}
		}
		seen[m.Key] = true
	}
	if len(seen) != 7 || !reflect.DeepEqual(set.Meta().Categories, map[string]string{"bounty": "漏洞赏金", "audit": "白盒审计", "offensive": "攻击模拟", "compliance": "合规评估", "lab": "靶场竞赛"}) {
		t.Fatalf("模式数 / 分类名：%v", seen)
	}
}
