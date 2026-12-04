package vulnintel

import (
	"bytes"
	"compress/gzip"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestNormalizeCVEID(t *testing.T) {
	for in, want := range map[string]string{
		"CVE-2021-44228": "CVE-2021-44228", " cve-2021-44228 ": "CVE-2021-44228",
		"CVE-2024-34": "", "CVE-2021-44228x": "", "": "", "RHSA-2021:0000": "",
	} {
		if got := NormalizeCVEID(in); got != want {
			t.Errorf("NormalizeCVEID(%q) = %q, want %q", in, got, want)
		}
	}
}

// ParseCVEID 分三种：没给（空、全空白）不出错；写了但形态不对报 ErrBadCVEID；规范的回大写编号。
func TestParseCVEID(t *testing.T) {
	for _, blank := range []string{"", "   ", "\t\n"} {
		if id, err := ParseCVEID(blank); id != "" || err != nil {
			t.Errorf("ParseCVEID(%q) = %q, %v；没给应当空串、不出错", blank, id, err)
		}
	}
	for _, bad := range []string{"log4shell", "CVE-2024-34", "CVE-2021-44228x", "RHSA-2021:0000"} {
		id, err := ParseCVEID(bad)
		if id != "" || !errors.Is(err, ErrBadCVEID) {
			t.Errorf("ParseCVEID(%q) = %q, %v；形态不对应当空串、ErrBadCVEID", bad, id, err)
		}
	}
	if id, err := ParseCVEID(" cve-2099-9401 "); id != "CVE-2099-9401" || err != nil {
		t.Errorf("ParseCVEID 规范后 = %q, %v", id, err)
	}
}

func TestParseKEV(t *testing.T) {
	raw := []byte(`{"title":"CISA Catalog of Known Exploited Vulnerabilities","catalogVersion":"1.0","count":2,
	  "vulnerabilities":[
	    {"cveID":"CVE-2021-43798","vendorProject":"Grafana","product":"Grafana","vulnerabilityName":"Grafana Path Traversal Vulnerability",
	     "dateAdded":"2025-10-09T00:00:00.0000Z","shortDescription":"x","requiredAction":"Apply mitigations.",
	     "dueDate":"2025-10-30T00:00:00.0000Z","knownRansomwareCampaignUse":"Unknown","notes":"n"},
	    {"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j2","vulnerabilityName":"Apache Log4j2 Remote Code Execution Vulnerability",
	     "dateAdded":"2021-12-10T00:00:00.0000Z","requiredAction":"Apply updates.","dueDate":"2021-12-24T00:00:00.000Z",
	     "knownRansomwareCampaignUse":"Known"}
	  ]}`)
	got, err := ParseKEV(raw)
	if err != nil {
		t.Fatalf("ParseKEV: %v", err)
	}
	want := []KEVEntry{
		{CVE: "CVE-2021-43798", Vendor: "Grafana", Product: "Grafana", Name: "Grafana Path Traversal Vulnerability",
			DateAdded: "2025-10-09", DueDate: "2025-10-30", RequiredAction: "Apply mitigations.", KnownRansomware: "Unknown"},
		{CVE: "CVE-2021-44228", Vendor: "Apache", Product: "Log4j2", Name: "Apache Log4j2 Remote Code Execution Vulnerability",
			DateAdded: "2021-12-10", DueDate: "2021-12-24", RequiredAction: "Apply updates.", KnownRansomware: "Known"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseKEV = %+v, want %+v", got, want)
	}
}

func TestParseKEVRejectsBadInput(t *testing.T) {
	if _, err := ParseKEV([]byte(`{"vulnerabilities":[`)); err == nil {
		t.Fatal("坏 JSON 应当报错")
	}
	// 没有 CVE 编号的条目丢掉，其余照收；一条都没有也算成功（空切片）。
	got, err := ParseKEV([]byte(`{"vulnerabilities":[{"cveID":"","vendorProject":"x"},{"cveID":"CVE-2020-0001"}]}`))
	if err != nil || len(got) != 1 || got[0].CVE != "CVE-2020-0001" {
		t.Fatalf("没有编号的条目应当丢掉，得到 %+v, %v", got, err)
	}
}

func TestParseEPSS(t *testing.T) {
	raw := []byte("model,v2,2026-12-02\n" +
		"cve,epss,percentile\n" +
		"CVE-2021-43798,0.894730,0.990520\n" +
		"CVE-2021-44228,0.975110,0.995710\n" +
		"CVE-1999-0001,0.000010,0.000220\n")
	got, err := ParseEPSS(raw)
	if err != nil {
		t.Fatalf("ParseEPSS: %v", err)
	}
	want := []EPSSRow{
		{CVE: "CVE-2021-43798", Score: 0.89473, Percentile: 0.99052},
		{CVE: "CVE-2021-44228", Score: 0.97511, Percentile: 0.99571},
		{CVE: "CVE-1999-0001", Score: 0.00001, Percentile: 0.00022},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseEPSS = %+v, want %+v", got, want)
	}
}

func TestParseEPSSSkipsBadLines(t *testing.T) {
	raw := []byte("model,v2,2026-12-02\ncve,epss,percentile\nCVE-2020-0001,abc,0.5\nnot-a-cve,0.1,0.2\nCVE-2020-0002,0.5,0.6\n")
	got, err := ParseEPSS(raw)
	if err != nil {
		t.Fatalf("ParseEPSS: %v", err)
	}
	if len(got) != 1 || got[0].CVE != "CVE-2020-0002" || got[0].Score != 0.5 || got[0].Percentile != 0.6 {
		t.Fatalf("坏行应当跳过、好行照收，得到 %+v", got)
	}
}

func TestParseEPSSErrorsWhenNothingParsed(t *testing.T) {
	if _, err := ParseEPSS([]byte("")); err == nil {
		t.Fatal("空输入应当报错")
	}
	if _, err := ParseEPSS([]byte(strings.Repeat("garbage\n", 3))); err == nil {
		t.Fatal("一行都解不出时应当报错，免得把整库的分数清成空")
	}
}

// 解压后超过上限的 gzip 要报错：悄悄截断会把半份当成整份，整表替换之后全库的分数就缺了一大截，还看不出错。
func TestParseEPSSRejectsOversizedGzip(t *testing.T) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("CVE-2021-0001,0.5,0.5\n"), 1<<16)
	for written := int64(0); written <= epssMaxDecompressed; written += int64(len(chunk)) {
		if _, err := zw.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	rows, err := ParseEPSS(buf.Bytes())
	if err == nil || !strings.Contains(err.Error(), "超过") {
		t.Fatalf("解压后超过上限应报错：rows=%d err=%v", len(rows), err)
	}
	// 上限以内的 gzip 照常解。
	var small bytes.Buffer
	zw, _ = gzip.NewWriterLevel(&small, gzip.BestSpeed)
	_, _ = zw.Write([]byte("#model_version:v2025.01.01\nCVE-2021-0001,0.5,0.6\nCVE-2021-0002,0.25,0.4\n"))
	_ = zw.Close()
	if rows, err = ParseEPSS(small.Bytes()); err != nil || len(rows) != 2 {
		t.Fatalf("上限以内的 gzip 应解出 2 行：rows=%d err=%v", len(rows), err)
	}
	// 截断的 gzip（不是超限、是坏了）同样报错，不是空手而归。
	if _, err = ParseEPSS(append(small.Bytes()[:len(small.Bytes())/2], 0, 0, 0)); err == nil {
		t.Fatal("截断的 gzip 应当报错")
	}
}
