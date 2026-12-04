package poc

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestNormalizeCleansEveryField(t *testing.T) {
	enabled := false
	in, err := Normalize(Input{
		Name:        "  Foo \x00  Bar  ",
		CVE:         []string{"cve-2021-44228", "CVE-2021-44228", " CNVD-2020-1234 ", "", "cve-2021-45046"},
		Product:     " Apache \x00Log4j ",
		VulnType:    " SQLI ",
		Severity:    " HIGH ",
		Tags:        []string{"RCE", "rce", " Web "},
		Description: " line one\r\nline two ",
		Content:     "a\r\nb\x00c",
		Refs:        []string{"https://a.example", "https://a.example", "https://b.example"},
		Category:    " Verify ",
		Enabled:     &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	if in.Name != "Foo Bar" {
		t.Errorf("name=%q", in.Name)
	}
	if got, want := strings.Join(in.CVE, ","), "CVE-2021-44228,CNVD-2020-1234,CVE-2021-45046"; got != want {
		t.Errorf("cve=%q want %q（去重、CVE 大写、非 CVE 原样）", got, want)
	}
	if in.Product != "Apache Log4j" || in.VulnType != "sqli" || in.Severity != "high" {
		t.Errorf("product=%q vuln_type=%q severity=%q", in.Product, in.VulnType, in.Severity)
	}
	if got := strings.Join(in.Tags, ","); got != "rce,web" {
		t.Errorf("tags=%q", got)
	}
	if in.Description != "line one\r\nline two" {
		t.Errorf("description 应只去首尾空白、保留行内的 CRLF：%q", in.Description)
	}
	if in.Content != "a\nbc" {
		t.Errorf("content=%q（CRLF 转 LF、去 NUL）", in.Content)
	}
	if len(in.Refs) != 2 || in.Refs[1] != "https://b.example" {
		t.Errorf("refs=%v", in.Refs)
	}
	if in.Category != "verify" || in.Source != SourceManual || in.Enabled != &enabled || in.Verified != nil {
		t.Errorf("category=%q source=%q enabled=%v verified=%v", in.Category, in.Source, in.Enabled == &enabled, in.Verified)
	}
	if !strings.HasPrefix(in.Key, "manual:") || len(in.Key) != len("manual:")+64 {
		t.Errorf("没给 Key 时应按名称 + 正文推导：%q", in.Key)
	}
}

func TestNormalizeRejectsBadInput(t *testing.T) {
	cases := map[string]Input{
		"名称为空":       {Name: "  \x00 ", Content: "x"},
		"名称过长":       {Name: strings.Repeat("长", MaxNameRunes+1), Content: "x"},
		"正文过长":       {Name: "x", Content: strings.Repeat("a", MaxContentBytes+1)},
		"正文不是 UTF-8": {Name: "x", Content: "a\xffb"},
		"描述不是 UTF-8": {Name: "x", Content: "x", Description: "a\xfeb"},
		"类别不认识":      {Name: "x", Content: "x", Category: "weapon"},
	}
	for name, in := range cases {
		if _, err := Normalize(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s：应报 ErrInvalid，实际 %v", name, err)
		}
	}
	// 正好卡在上限上的要能过。
	if _, err := Normalize(Input{Name: strings.Repeat("长", MaxNameRunes), Content: strings.Repeat("a", MaxContentBytes)}); err != nil {
		t.Errorf("上限以内的被拒了：%v", err)
	}
	if _, err := Normalize(Input{Name: "x", Content: "x", Category: CategoryExploit}); err != nil {
		t.Errorf("exploit 是合法类别：%v", err)
	}
}

func TestNormalizeCapsLists(t *testing.T) {
	tags := make([]string, 0, MaxListItems+40)
	// 每项带互不相同的前缀：截断后仍然互不相同，才能验证「截到上限项数」而不是「截断后撞成重复」。
	for i := 0; i < MaxListItems+40; i++ {
		tags = append(tags, fmt.Sprintf("t%03d-", i)+strings.Repeat("x", i+1))
	}
	in, err := Normalize(Input{
		Name:    "x",
		Content: "x",
		Tags:    tags,
		Refs:    []string{"https://" + strings.Repeat("r", MaxRefRunes+50)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Tags) != MaxListItems {
		t.Errorf("tags 应截到 %d 项，实际 %d", MaxListItems, len(in.Tags))
	}
	if got := len([]rune(in.Tags[MaxListItems-1])); got != MaxListFieldRunes {
		t.Errorf("列表里单项应截到 %d 个字符，实际 %d", MaxListFieldRunes, got)
	}
	if len(in.Refs) != 1 || len(in.Refs[0]) != MaxRefRunes {
		t.Errorf("refs 单项应截到 %d 个字符，实际 %d", MaxRefRunes, len(in.Refs[0]))
	}
}

func TestManualKeyIgnoresCaseAndSpacingOfName(t *testing.T) {
	a := ManualKey("Foo  Bar", "body")
	if a != ManualKey("  foo bar ", "body") {
		t.Error("名称只差大小写 / 空白时应是同一个身份")
	}
	if a == ManualKey("Foo Bar", "body ") {
		t.Error("正文不同应是不同身份")
	}
	if a == ManualKey("other", "body") {
		t.Error("名称不同应是不同身份")
	}
}

func TestPocEnabledDefaultsTrue(t *testing.T) {
	if !pocEnabled(nil) {
		t.Error("没给 enabled 时默认启用")
	}
	off := false
	if pocEnabled(&off) {
		t.Error("显式关闭应生效")
	}
}

func TestCategoryLabels(t *testing.T) {
	if got, want := CategoryLabel(CategoryVerify), "验证"; got != want {
		t.Errorf("CategoryLabel(verify)=%q want %q", got, want)
	}
	if got, want := CategoryLabel(CategoryExploit), "利用"; got != want {
		t.Errorf("CategoryLabel(exploit)=%q want %q", got, want)
	}
	if got, want := CategoryLabel(CategoryRecon), "信息收集"; got != want {
		t.Errorf("CategoryLabel(recon)=%q want %q", got, want)
	}
	if got := CategoryLabel(""); got != "未分类" {
		t.Errorf("CategoryLabel(\"\")=%q", got)
	}
}

func TestValidCategory(t *testing.T) {
	for _, ok := range []string{"", CategoryRecon, CategoryVerify, CategoryExploit, " Verify ", "EXPLOIT"} {
		if !ValidCategory(ok) {
			t.Errorf("ValidCategory(%q) 应为 true", ok)
		}
	}
	for _, bad := range []string{"util", "exploits", "信息收集", "verify,exploit"} {
		if ValidCategory(bad) {
			t.Errorf("ValidCategory(%q) 应为 false", bad)
		}
	}
}

func TestNormalizeCategory(t *testing.T) {
	for raw, want := range map[string]string{"": "", "  ": "", "recon": "recon", " Verify ": "verify", "EXPLOIT": "exploit"} {
		if got, err := NormalizeCategory(raw); err != nil || got != want {
			t.Errorf("NormalizeCategory(%q)=%q,%v want %q", raw, got, err, want)
		}
	}
	for _, bad := range []string{"util", "exploits", "信息收集", "verify,exploit"} {
		if _, err := NormalizeCategory(bad); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "类别") {
			t.Errorf("NormalizeCategory(%q) 应报带类别字样的 ErrInvalid，实际 %v", bad, err)
		}
	}
}

func TestReasonOf(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "包了一层的 ErrInvalid：只留原因",
			err:  fmt.Errorf("%w：检索词超过 500 个字符", ErrInvalid),
			want: "检索词超过 500 个字符",
		},
		{name: "光秃秃的 ErrInvalid：没有原因", err: ErrInvalid, want: ""},
		{name: "不是 ErrInvalid：原样", err: errors.New("connection reset"), want: "connection reset"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ReasonOf(tt.err); got != tt.want {
				t.Errorf("ReasonOf(%v) = %q，期望 %q", tt.err, got, tt.want)
			}
		})
	}
}
