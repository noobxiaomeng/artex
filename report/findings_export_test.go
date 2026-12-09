package report

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// CSV 导出给 Excel 打开：模型写入的单元格以 = + - @ 或制表符开头时，Excel 会当成
// 公式 / DDE 执行。导出时必须前置单引号，普通值不能被动到。
func TestFindingsCSVEscapesFormulaCells(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	fs := []*db.DBFinding{{
		ID: 1, Name: "=1+1", VulnClass: "+SUM(A1)", Severity: "high", Status: "pending",
		CVSS4Vector: "=cmd|'/c calc'!A0", CVSS4Nomenclature: "\tTab", TaskDescription: "-2+3",
		Summary: "@SUM(1,1)", CreatedAt: now,
	}, {
		ID: 2, Name: "普通标题", VulnClass: "SQL注入", Severity: "low", Status: "pending",
		CVSS4Vector: "CVSS:4.0/AV:N", CVSS4Nomenclature: "CVSS-B", TaskDescription: "对某站点做渗透",
		Summary: "概述", CreatedAt: now,
	}}
	rows, err := csv.NewReader(bytes.NewReader(FindingsCSV(fs))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("行数 %d", len(rows))
	}
	bad := rows[1]
	for i, want := range map[int]string{
		1: "'=1+1", 2: "'+SUM(A1)", 5: "'=cmd|'/c calc'!A0", 6: "'\tTab", 8: "'-2+3", 10: "'@SUM(1,1)",
	} {
		if bad[i] != want {
			t.Fatalf("第 %d 列 = %q，want %q（行：%v）", i, bad[i], want, bad)
		}
	}
	// 普通值不受影响。
	ok := rows[2]
	for i, want := range map[int]string{1: "普通标题", 2: "SQL注入", 5: "CVSS:4.0/AV:N", 8: "对某站点做渗透", 10: "概述"} {
		if ok[i] != want {
			t.Fatalf("普通值第 %d 列 = %q，want %q", i, ok[i], want)
		}
	}
}

// 待评估（unassessed / 空等级）不能与 critical 同权：导出时排在四档之后。
func TestFindingsExportSortsUnassessedLast(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	fs := []*db.DBFinding{
		{ID: 1, Name: "待评估甲", Severity: "unassessed", CreatedAt: now},
		{ID: 2, Name: "空等级乙", Severity: "", CreatedAt: now},
		{ID: 3, Name: "严重丙", Severity: "critical", CreatedAt: now},
		{ID: 4, Name: "低危丁", Severity: "low", CreatedAt: now},
	}
	rows, err := csv.NewReader(bytes.NewReader(FindingsCSV(fs))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(rows)-1)
	for _, r := range rows[1:] {
		got = append(got, r[1])
	}
	if strings.Join(got, ",") != "严重丙,低危丁,待评估甲,空等级乙" {
		t.Fatalf("排序 %v，want 严重丙,低危丁,待评估甲,空等级乙", got)
	}
}

// 前导空白后紧跟公式字符也要挡：不只跳过空格，制表符 / 回车等空白也一并跳过。
// Excel 会吃掉前导空白再当公式解析，`" \t=1+1"` 不能漏网。
func TestFindingsCSVEscapesFormulaAfterLeadingWhitespace(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	fs := []*db.DBFinding{{
		ID: 1, Name: " \t=1+1", VulnClass: "  +SUM(A1)", Severity: "high", Status: "pending",
		CVSS4Vector: "\t =cmd|'/c calc'!A0", CVSS4Nomenclature: " \r-2", TaskDescription: "  @SUM(1,1)",
		Summary: "普通摘要", CreatedAt: now,
	}}
	rows, err := csv.NewReader(bytes.NewReader(FindingsCSV(fs))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	row := rows[1]
	for i, want := range map[int]string{
		1: "' \t=1+1", 2: "'  +SUM(A1)", 5: "'\t =cmd|'/c calc'!A0", 6: "' \r-2", 8: "'  @SUM(1,1)",
	} {
		if row[i] != want {
			t.Fatalf("第 %d 列 = %q，want %q", i, row[i], want)
		}
	}
	if row[10] != "普通摘要" {
		t.Fatalf("普通摘要被误加前缀：%q", row[10])
	}
}
