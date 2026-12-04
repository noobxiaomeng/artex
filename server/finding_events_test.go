package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestFindingEventsEndpoint GET /api/exploration/findings/{id}/events 按写入顺序回漏洞的时间线：登记那一笔在最前，
// 证据回验那一笔带着核对细则；编号不对回 400，没有这条漏洞回 404，没有记录回空数组。
func TestFindingEventsEndpoint(t *testing.T) {
	f := newEngagementFixture(t)
	task, err := f.d.CreateTask("漏洞时间线", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.d.DeleteTask(task.ID) })
	recorded, err := f.d.Exploration(task.ExplorationID).RecordFinding(t.Context(), db.RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "SQL Injection", Name: "登录接口注入", Severity: "high", Worker: "work#1",
		EvidenceCheck: &db.FindingEvidenceCheck{Verdict: "partial", Anchors: 7, Matched: 5, Mode: "warn", Missing: []string{"app.example.test/admin/config"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// 时间线上再添一笔处置记录，看得出是按写入顺序排的。
	if _, err := f.d.SetFindingStatus(recorded.FindingID, db.FindingFixed); err != nil {
		t.Fatal(err)
	}

	code, raw := f.do("GET", "/api/exploration/findings/"+strconv.FormatInt(recorded.FindingID, 10)+"/events", "")
	if code != http.StatusOK {
		t.Fatalf("got %d %s", code, raw)
	}
	var events []db.FindingEventRow
	if err := json.Unmarshal(raw, &events); err != nil {
		t.Fatalf("%v：%s", err, raw)
	}
	if len(events) != 3 || events[0].Kind != "created" || events[1].Kind != db.FindingEventEvidenceVerified ||
		events[2].Kind != "status_changed" || events[2].ToValue != "fixed" {
		t.Fatalf("时间线 = %+v", events)
	}
	if ev := events[0]; ev.Actor != "work#1" || ev.ToValue != "high" || ev.Meta["name"] != "登录接口注入" || ev.Meta["vulnclass"] != "SQL Injection" {
		t.Fatalf("登记那一笔 = %+v", ev)
	}
	if ev := events[1]; ev.Actor != "system" || ev.ToValue != "partial" || ev.Meta["anchors"] != float64(7) ||
		ev.Meta["matched"] != float64(5) || ev.Meta["mode"] != "warn" || ev.CreatedAt.IsZero() {
		t.Fatalf("证据回验那一笔 = %+v", ev)
	}

	// 一条没有任何记录的漏洞（登记那一笔也抹掉）应回空数组。
	plain, err := f.d.Exploration(task.ExplorationID).RecordFinding(t.Context(), db.RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "没有记录", Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.Exec(`DELETE FROM finding_events WHERE finding_id=$1`, plain.FindingID); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{
		"/api/exploration/findings/0/events":                                              400,
		"/api/exploration/findings/999999999/events":                                      404,
		"/api/exploration/findings/" + strconv.FormatInt(plain.FindingID, 10) + "/events": 200,
	} {
		code, raw := f.do("GET", path, "")
		if code != want {
			t.Fatalf("GET %s = %d %s，想要 %d", path, code, raw, want)
		}
		if want == 200 && strings.TrimSpace(string(raw)) != "[]" {
			t.Fatalf("没有记录时应回空数组，实际 %s", raw)
		}
	}
}
