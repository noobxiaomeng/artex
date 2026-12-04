package engagement

import (
	"reflect"
	"strings"
	"testing"
)

func TestURLKey(t *testing.T) {
	for _, tc := range []struct{ name, raw, want string }{
		{"主机小写、末尾斜杠去掉", "https://A.Example.test/", "https://a.example.test/"},
		{"http 与 https 是两个目标", "http://a.example.test/x", "http://a.example.test/x"},
		{"写出来的默认端口不算数", "http://a.example.test:80/x?u=1", "http://a.example.test/x?u=1"},
		{"https 的默认端口", "https://a.example.test:443/x", "https://a.example.test/x"},
		{"非默认端口保留", "https://a.example.test:8443/x", "https://a.example.test:8443/x"},
		{"只去掉末尾的斜杠", "https://a.example.test//x//", "https://a.example.test//x"},
		{"片段丢掉", "https://a.example.test/x#top", "https://a.example.test/x"},
		{"查询原样保留", "https://a.example.test/x?b=2&a=1", "https://a.example.test/x?b=2&a=1"},
		{"IPv6 带端口", "http://[2001:DB8::1]:8080/x", "http://[2001:db8::1]:8080/x"},
		{"IPv6 默认端口", "http://[2001:db8::1]:80/", "http://[2001:db8::1]/"},
		{"协议与路径的大小写", "HTTPS://Example.TEST/Path", "https://example.test/Path"},
		{"首尾空白", "  https://a.example.test/x  ", "https://a.example.test/x"},
		{"不是地址", "随便一句话", ""},
		{"不是 http", "ftp://a.example.test/x", ""},
		{"没有主机", "https:///x", ""},
		{"端口写坏了", "https://a.example.test:x/", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := URLKey(tc.raw); got != tc.want {
				t.Fatalf("URLKey(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestSummaryURLKeys(t *testing.T) {
	got := SummaryURLKeys("先测 https://a.example.test/x?u=1，再测 https://A.example.test/x?u=1；最后看 http://a.example.test/x。")
	want := []string{"https://a.example.test/x?u=1", "http://a.example.test/x"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SummaryURLKeys = %v, want %v", got, want)
	}
	if got := SummaryURLKeys("没有地址"); got == nil || len(got) != 0 {
		t.Fatalf("认不出地址应返回空切片：%#v", got)
	}
}

func TestTriageIntent(t *testing.T) {
	if !TriageIntent(TriageMarker+"读取任务描述里附带的 url.txt") || !TriageIntent("[P1] "+TriageMarker+"补做剩余 URL") {
		t.Fatal("带分诊标记的应是分诊意图")
	}
	if TriageIntent("测 https://a.example.test/") || TriageIntent("") {
		t.Fatal("不带标记的不该算分诊意图")
	}
}

// SRC 的第一步种子意图就是一条分诊意图：引擎靠这个标记让它先跑，两头用的是同一个常量。
func TestSRCSeedIntentIsTriage(t *testing.T) {
	src := builtinMode(t, ModeSRC)
	if !strings.HasPrefix(src.SeedIntent(), TriageMarker) || !TriageIntent(src.SeedIntent()) {
		t.Fatalf("SRC 的第一步应以分诊标记起头：%q", src.SeedIntent())
	}
	if src.MinWorkers != 6 {
		t.Fatalf("SRC 的 Worker 数预填下限应是 6：%d", src.MinWorkers)
	}
	for _, m := range src.Constraints {
		if TriageIntent(m.Text) {
			t.Fatalf("硬约束里不该出现分诊标记：%q", m.Text)
		}
	}
	// 只有 SRC 约定了 Worker 下限；别处出现「【分诊】」的只有它的第一步与给 planner 的说明。
	set, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range set.List() {
		if mode.Key == ModeSRC {
			continue
		}
		if mode.MinWorkers != 0 || TriageIntent(mode.SeedIntent()) {
			t.Fatalf("%s 不该有 Worker 下限或分诊意图：min_workers=%d first_intent=%q", mode.Key, mode.MinWorkers, mode.SeedIntent())
		}
	}
}
