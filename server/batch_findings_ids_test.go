package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 发现页的「批量处置」「批量收录裁决」两个按钮传的是字符串 id 数组（前端 Set<string>，
// 避开 JS 的大数精度问题），后端却按 []int64 解码：整个批量复核工作流从界面不可达。
// 与 delivery-check 同一口径：数字与数字字符串都收。
//
// 两种写法各发一次真实的状态变化（不是同一个值重放两次）：BatchSetFindingStatus 只数
// 真正变了的行（与单条接口同口径，同值不算更新），第二次再发 confirmed 会得到 updated=0。
// 这条用例要验的是「数字 id 也被接受」，不是「同值重放算不算更新」。
func TestBatchFindingEndpointsAcceptStringIDs(t *testing.T) {
	f := newDeliveryFixture(t)
	id := strconv.FormatInt(f.readyID, 10)

	for _, tc := range []struct{ body, status string }{
		{`{"ids":["` + id + `"],"status":"confirmed"}`, db.FindingConfirmed},
		{`{"ids":[` + id + `],"status":"ignored"}`, db.FindingIgnored},
	} {
		rec := f.do("POST", "/api/exploration/findings/batch-status", tc.body)
		if rec.Code != http.StatusOK {
			t.Fatalf("批量处置 %s：got %d %s", tc.body, rec.Code, rec.Body.String())
		}
		var out struct {
			Updated int64  `json:"updated"`
			Status  string `json:"status"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Updated != 1 || out.Status != tc.status {
			t.Fatalf("批量处置 %s：%v %s", tc.body, err, rec.Body.String())
		}
		if got, err := f.d.GetFinding(f.readyID); err != nil || got == nil || got.Status != tc.status {
			t.Fatalf("批量处置应落库：%+v %v", got, err)
		}
	}

	for _, tc := range []struct{ body, status string }{
		{`{"ids":["` + id + `"],"intake_status":"eligible","intake_reason":"人工复核"}`, "eligible"},
		{`{"ids":[` + id + `],"intake_status":"rejected","intake_reason":"人工复核"}`, "rejected"},
	} {
		rec := f.do("POST", "/api/exploration/findings/batch-intake", tc.body)
		if rec.Code != http.StatusOK {
			t.Fatalf("批量收录 %s：got %d %s", tc.body, rec.Code, rec.Body.String())
		}
		var out struct {
			Updated      int64  `json:"updated"`
			IntakeStatus string `json:"intake_status"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Updated != 1 || out.IntakeStatus != tc.status {
			t.Fatalf("批量收录 %s：%v %s", tc.body, err, rec.Body.String())
		}
	}

	// 非数字字符串仍然报错（不静默吞掉）。
	if rec := f.do("POST", "/api/exploration/findings/batch-status", `{"ids":["abc"],"status":"confirmed"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("非数字 id 应 400，got %d %s", rec.Code, rec.Body.String())
	}
}

// TestIDListRejectsJSONNull 钉住 idList 的解码契约（不连库）：数字、数字字符串都收，
// 其余（null / 非数字字符串 / 布尔 / 小数）一律报错——批量处置与收录裁决靠「解析失败整单 400」
// 保证不会只改一部分。null 走的是数字分支（json.Unmarshal(null, &n) 返回 nil），单独钉一条。
func TestIDListRejectsJSONNull(t *testing.T) {
	var ok idList
	if err := json.Unmarshal([]byte(`["12",13]`), &ok); err != nil || len(ok) != 2 || ok[0] != 12 || ok[1] != 13 {
		t.Fatalf("数字与数字字符串都应解出来：%v %v", ok, err)
	}
	for _, raw := range []string{`["12",null]`, `[null]`, `["12","abc"]`, `["12",""]`, `[12.5]`, `[true]`} {
		var got idList
		if err := json.Unmarshal([]byte(raw), &got); err == nil {
			t.Fatalf("%s 应解码失败（否则会被当成合法 id 混进整单），实际 %v", raw, got)
		}
	}
}

// 混进一个脏 id 不能「静默只改一部分」：整单 400、一条都不动。
// （idList 以前对 ParseInt 失败的元素是 continue 丢弃，{"ids":["12","abc"]} 会 200 且只更新 12。）
// JSON null 也走数字分支（json.Unmarshal(null, &n) 返回 nil 且把 n 留成 0），
// 不判掉就解成 0 号，len>0 照样过数量检查、回 200——同一种「只改一部分」的故障形态。
func TestBatchFindingEndpointsRejectPartiallyInvalidIDs(t *testing.T) {
	f := newDeliveryFixture(t)
	before, err := f.d.GetFinding(f.readyID)
	if err != nil || before == nil {
		t.Fatalf("读取漏洞失败：%v", err)
	}
	id := strconv.FormatInt(f.readyID, 10)

	for _, tc := range []struct{ path, body string }{
		{"/api/exploration/findings/batch-status", `{"ids":["` + id + `","abc"],"status":"confirmed"}`},
		{"/api/exploration/findings/batch-intake", `{"ids":["` + id + `",""],"intake_status":"eligible","intake_reason":"人工复核"}`},
		{"/api/exploration/findings/batch-status", `{"ids":["` + id + `",null],"status":"confirmed"}`},
		{"/api/exploration/findings/batch-intake", `{"ids":["` + id + `",null],"intake_status":"eligible","intake_reason":"人工复核"}`},
		{"/api/exploration/findings/batch-status", `{"ids":[null],"status":"confirmed"}`},
		{"/api/exploration/findings/batch-intake", `{"ids":[null],"intake_status":"eligible","intake_reason":"人工复核"}`},
	} {
		rec := f.do("POST", tc.path, tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s 混入脏 id 应 400（不能只改合法的那些），got %d %s", tc.path, rec.Code, rec.Body.String())
		}
		after, err := f.d.GetFinding(f.readyID)
		if err != nil || after == nil {
			t.Fatalf("读取漏洞失败：%v", err)
		}
		if after.Status != before.Status || after.IntakeStatus != before.IntakeStatus {
			t.Fatalf("%s 整单被拒时不该动库：status %q→%q，intake %q→%q",
				tc.path, before.Status, after.Status, before.IntakeStatus, after.IntakeStatus)
		}
	}
}
