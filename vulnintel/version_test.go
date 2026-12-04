package vulnintel

import (
	"reflect"
	"testing"
)

func TestEvalConstraints(t *testing.T) {
	tomcatRange := Constraint{Source: "nvd", ProductKey: "apache tomcat", Rules: []Rule{
		{Affected: true, Op: "range", Start: "9.0.0", StartIncl: true, End: "9.0.31"}}}
	tomcatAny := Constraint{Source: "cna", ProductKey: "tomcat", Rules: []Rule{{Affected: true, Op: "any"}}}
	tomcatUnknown := Constraint{Source: "cna", ProductKey: "tomcat", Rules: []Rule{{Affected: true, Op: "unknown", Raw: "9.0.0-M"}}}
	nginxAny := Constraint{Source: "nvd", ProductKey: "nginx", Rules: []Rule{{Affected: true, Op: "any"}}}
	nginxUnknown := Constraint{Source: "cna", ProductKey: "nginx", Rules: []Rule{{Affected: true, Op: "unknown", Raw: "*"}}}
	tests := []struct {
		name    string
		product string
		version string
		cs      []Constraint
		want    Tri
	}{
		{"落在范围里", "tomcat", "9.0.1", []Constraint{tomcatRange}, TriYes},
		{"范围的终点不含", "tomcat", "9.0.31", []Constraint{tomcatRange}, TriNo},
		{"别的产品说命中，不算数", "tomcat", "9.0.31", []Constraint{nginxAny, tomcatRange}, TriNo},
		{"别的产品判不出，不算数", "tomcat", "9.0.1", []Constraint{nginxUnknown, tomcatRange}, TriYes},
		{"对得上的约束里有判不出的，判不出", "tomcat", "9.0.31", []Constraint{tomcatRange, tomcatUnknown}, TriUnknown},
		{"对得上的约束里有一条命中的，命中", "tomcat", "9.0.31", []Constraint{tomcatRange, tomcatAny}, TriYes},
		{"一条都对不上", "nginx", "9.0.1", []Constraint{tomcatRange}, TriUnknown},
		{"没有约束", "tomcat", "9.0.1", nil, TriUnknown},
		{"没给版本", "tomcat", "", []Constraint{tomcatRange}, TriUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := EvalConstraints(tt.product, tt.version, tt.cs); got != tt.want {
				t.Fatalf("EvalConstraints(%q, %q) = %v, want %v", tt.product, tt.version, got, tt.want)
			}
		})
	}
}

func TestDescribeRules(t *testing.T) {
	tests := []struct {
		name  string
		rules []Rule
		want  string
	}{
		{"区间", []Rule{{Affected: true, Op: "range", Start: "9.0.0", StartIncl: true, End: "9.0.31"}}, "9.0.0 ≤ x < 9.0.31"},
		{"区间两头都不含", []Rule{{Affected: true, Op: "range", Start: "1.0", End: "2.0", EndIncl: true}}, "1.0 < x ≤ 2.0"},
		{"只有上沿", []Rule{{Affected: true, Op: "range", End: "4.2.1"}}, "x < 4.2.1"},
		{"精确", []Rule{{Affected: true, Op: "exact", Version: "8.3.0"}}, "= 8.3.0"},
		{"不限", []Rule{{Affected: true, Op: "any"}}, "*"},
		{"认不出的写法给原文", []Rule{{Affected: true, Op: "unknown", Raw: "all versions before 4.2.1"}}, "all versions before 4.2.1"},
		{"认不出又没有原文", []Rule{{Affected: true, Op: "unknown"}}, "判不出"},
		{"明确不受影响的", []Rule{{Affected: false, Op: "exact", Version: "8.3.0"}}, "不受影响: = 8.3.0"},
		{"多条", []Rule{{Affected: true, Op: "exact", Version: "8.3.0"}, {Affected: true, Op: "range", Start: "8.5.0", StartIncl: true, End: "8.5.7"}},
			"= 8.3.0；8.5.0 ≤ x < 8.5.7"},
		{"没有规则", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := DescribeRules(tt.rules); got != tt.want {
				t.Fatalf("DescribeRules(%+v) = %q, want %q", tt.rules, got, tt.want)
			}
		})
	}
}

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want int  // -1 / 0 / 1
		ok   bool // 能不能比
	}{
		{"相同", "8.0.7", "8.0.7", 0, true},
		{"段数不同按补零", "8.3", "8.3.0", 0, true},
		{"按数字比而不是按字符串", "8.0.10", "8.0.9", 1, true},
		{"预发布小于正式版", "8.0.0-beta1", "8.0.0", -1, true},
		{"补丁字母按字母序", "1.1.1k", "1.1.1l", -1, true},
		{"常见的两段比较", "2.4.49", "2.4.51", -1, true},
		{"年份版本 10 大于 1", "2021.1", "2021.10", -1, true},
		{"多一段的大", "9.0.0.1", "9.0.0", 1, true},
		{"开头不是数字比不了", "abc", "1.0", 0, false},
		{"空串比不了", "", "1.0", 0, false},
		{"两边都空算相同", "", "", 0, true},
		{"带前缀 v 的不算数字", "v1.0", "1.0", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := CompareVersions(tt.a, tt.b)
			if ok != tt.ok {
				t.Fatalf("CompareVersions(%q, %q) ok = %v, want %v", tt.a, tt.b, ok, tt.ok)
			}
			if got != tt.want {
				t.Fatalf("CompareVersions(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
			}
		})
	}
}

func TestVersionOf(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"空格隔开的版本", "Tomcat 8.5.38", "8.5.38"},
		{"斜杠隔开的版本", "nginx/1.25.3", "1.25.3"},
		{"后面还有别的也不管", "Apache-HTTPD/2.4.49 (Ubuntu)", "2.4.49"},
		{"带预发布后缀", "Grafana 8.0.0-beta1", "8.0.0-beta1"},
		{"补丁字母", "OpenSSL/1.1.1k", "1.1.1k"},
		{"两段也算", "PHP 7.4", "7.4"},
		{"没有版本", "jQuery", ""},
		{"只有一个数字不算版本", "Windows Server 2019", ""},
		{"带 v 前缀的版本", "v2.4.49", "2.4.49"},
		{"取第一个", "jQuery 3.6.0 / Bootstrap 4.6.2", "3.6.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := VersionOf(tt.in); got != tt.want {
				t.Fatalf("VersionOf(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestParseAffectedVersion(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []Rule
	}{
		{"区间", ">= 8.0.0, < 8.0.7", []Rule{{Affected: true, Op: "range", Start: "8.0.0", StartIncl: true, End: "8.0.7", Raw: ">= 8.0.0, < 8.0.7"}}},
		{"等号", "= 8.3.0", []Rule{{Affected: true, Op: "exact", Version: "8.3.0", Raw: "= 8.3.0"}}},
		{"光秃秃的版本号算精确", "8.0.0-beta1", []Rule{{Affected: true, Op: "exact", Version: "8.0.0-beta1", Raw: "8.0.0-beta1"}}},
		{"大于等于", "≥ 2.0", []Rule{{Affected: true, Op: "range", Start: "2.0", StartIncl: true, Raw: "≥ 2.0"}}},
		{"小于", "< 1.2.3", []Rule{{Affected: true, Op: "range", End: "1.2.3", Raw: "< 1.2.3"}}},
		{"判不出的写法", "all versions before 4.2.1", []Rule{{Affected: true, Op: "unknown", Raw: "all versions before 4.2.1"}}},
		{"通配符", "*", []Rule{{Affected: true, Op: "unknown", Raw: "*"}}},
		{"空串", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ParseAffectedVersion(tt.in)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("ParseAffectedVersion(%q) = %+v, want %+v", tt.in, got, tt.want)
			}
		})
	}
}

func TestEvalRules(t *testing.T) {
	nvdRange := Rule{Affected: true, Op: "range", Start: "8.0.1", StartIncl: true, End: "8.0.7"}
	tests := []struct {
		name    string
		version string
		rules   []Rule
		want    Tri
	}{
		{"区间内", "8.0.3", []Rule{nvdRange}, TriYes},
		{"区间下沿含", "8.0.1", []Rule{nvdRange}, TriYes},
		{"区间上沿不含", "8.0.7", []Rule{nvdRange}, TriNo},
		{"区间外", "8.1.0", []Rule{nvdRange}, TriNo},
		{"精确命中", "8.3.0", []Rule{{Affected: true, Op: "exact", Version: "8.3.0"}}, TriYes},
		{"精确命中（段数不同）", "8.3", []Rule{{Affected: true, Op: "exact", Version: "8.3.0"}}, TriYes},
		{"精确不中", "8.3.1", []Rule{{Affected: true, Op: "exact", Version: "8.3.0"}}, TriNo},
		{"预发布与正式版是两个版本", "8.0.0", []Rule{{Affected: true, Op: "exact", Version: "8.0.0-beta1"}}, TriNo},
		{"不限版本", "0.0.1", []Rule{{Affected: true, Op: "any"}}, TriYes},
		{"没有版本判不了", "", []Rule{{Affected: true, Op: "any"}}, TriUnknown},
		{"没有约束判不了", "1.0", nil, TriUnknown},
		{"判不出的写法", "9.1", []Rule{{Affected: true, Op: "unknown", Raw: "all"}}, TriUnknown},
		{"版本本身比不了", "x.y", []Rule{nvdRange}, TriUnknown},
		{"有一条命中就算命中", "9.1", []Rule{{Affected: true, Op: "unknown"}, {Affected: true, Op: "exact", Version: "9.1"}}, TriYes},
		{"都不命中但有判不出的", "9.2", []Rule{{Affected: true, Op: "unknown"}, {Affected: true, Op: "exact", Version: "9.1"}}, TriUnknown},
		{"能判的都不命中", "9.2", []Rule{{Affected: true, Op: "exact", Version: "9.1"}, nvdRange}, TriNo},
		{"明确不受影响的版本优先", "8.0.7", []Rule{{Affected: true, Op: "any"}, {Affected: false, Op: "exact", Version: "8.0.7"}}, TriNo},
		{"明确不受影响的区间", "8.1.5", []Rule{{Affected: true, Op: "any"}, {Affected: false, Op: "range", Start: "8.1.0", StartIncl: true}}, TriNo},
		{"不在不受影响范围里", "8.0.5", []Rule{{Affected: true, Op: "any"}, {Affected: false, Op: "exact", Version: "8.0.7"}}, TriYes},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := EvalRules(tt.version, tt.rules); got != tt.want {
				t.Fatalf("EvalRules(%q, %+v) = %q, want %q", tt.version, tt.rules, got, tt.want)
			}
		})
	}
}
