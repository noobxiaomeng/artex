package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/Autumn-27/artex/taskprofile"
)

// withEvidenceOnly 把快照里 definition.rules.evidence_only 改成给定值：内容变了、版本号没变
// （3.5 改档位定义时就没升版本号）。
func withEvidenceOnly(t *testing.T, raw json.RawMessage, value bool) json.RawMessage {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	def, ok := v.(map[string]any)["definition"].(map[string]any)
	if !ok {
		t.Fatalf("快照里没有 definition：%s", raw)
	}
	rules, ok := def["rules"].(map[string]any)
	if !ok {
		t.Fatalf("快照的 definition 里没有 rules：%s", raw)
	}
	rules["evidence_only"] = value
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// 计划是纯数据，比的是快照内容而不是版本号：内容和当前定义一样就不动；不一样（哪怕版本号相同）
// 就经中转档换一圈（通用 ↔ SRC）。红队档有额外约束，既不拿它中转，也不在刷新范围内。
func TestPlanRefresh(t *testing.T) {
	def, err := taskprofile.Load("general")
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := db.MarshalProfileSnapshot(def)
	if err != nil {
		t.Fatal(err)
	}
	current, err := planRefresh(7, &db.TaskProfile{Key: "general", Stance: "standard", Version: def.Version, Snapshot: snapshot}, def)
	if err != nil {
		t.Fatal(err)
	}
	if !current.Already || current.Detour != "" || current.TaskID != 7 {
		t.Fatalf("快照与当前定义一致时不应再换档：%+v", current)
	}
	changed := withEvidenceOnly(t, snapshot, !jsonHasEvidenceOnly(t, snapshot))
	sameVersion, err := planRefresh(7, &db.TaskProfile{Key: "general", Stance: "standard", Version: def.Version, Snapshot: changed}, def)
	if err != nil {
		t.Fatal(err)
	}
	if sameVersion.Already || sameVersion.Detour != "src" {
		t.Fatalf("版本号没变但内容变了，也要刷新：%+v", sameVersion)
	}
	for key, detour := range map[string]string{"general": "src", "src": "general"} {
		d, err := taskprofile.Load(key)
		if err != nil {
			t.Fatal(err)
		}
		p, err := planRefresh(9, &db.TaskProfile{Key: key, Stance: "no_refusal", Version: "0.0.0-old", Snapshot: changed}, d)
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if p.Already || p.Detour != detour || p.Profile != key || p.Stance != "no_refusal" ||
			p.FromVersion != "0.0.0-old" || p.ToVersion != d.Version {
			t.Fatalf("%s 的刷新计划不对：%+v", key, p)
		}
	}
	redteam, err := taskprofile.Load("redteam")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := planRefresh(9, &db.TaskProfile{Key: "redteam", Stance: "standard", Snapshot: changed}, redteam); err == nil {
		t.Fatal("红队档不在刷新范围内，应报错")
	}
}

func jsonHasEvidenceOnly(t *testing.T, raw json.RawMessage) bool {
	t.Helper()
	var envelope struct {
		Definition struct {
			Rules struct {
				EvidenceOnly bool `json:"evidence_only"`
			} `json:"rules"`
		} `json:"definition"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	return envelope.Definition.Rules.EvidenceOnly
}

// TestRefreshTask 走真实库：旧快照经中转档换一圈后是当前定义的内容，档位 / 口径 / 模式都没变，
// 换档告知被取走，审计表多两行；已是当前内容的任务不再动、不再写审计。
func TestRefreshTask(t *testing.T) {
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	dbtest.AssertCurrentDatabase(t, pg)

	task, err := pg.CreateTaskWithOptions("刷新档位快照", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	def, err := taskprofile.Load("general")
	if err != nil {
		t.Fatal(err)
	}
	// 把快照的版本改成旧的，模拟「档位定义升级过、存量任务还停在旧快照」。
	if _, err := pg.Exec(`UPDATE tasks SET profile_snapshot = jsonb_set(jsonb_set(profile_snapshot,
 '{version}', to_jsonb($1::text)), '{definition,version}', to_jsonb($1::text)) WHERE id=$2`, "0.0.0-old", task.ID); err != nil {
		t.Fatal(err)
	}
	before, err := pg.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}

	p, err := refreshTask(pg, task.ID)
	if err != nil {
		t.Fatalf("refreshTask: %v", err)
	}
	if p.Already || p.FromVersion != "0.0.0-old" || p.Profile != before.Profile || p.Stance != "standard" ||
		p.ToVersion != def.Version || !strings.Contains(p.Notice, "换到") {
		t.Fatalf("刷新结果不对：%+v", p)
	}
	after, err := pg.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Profile != before.Profile || after.Stance != before.Stance || after.Mode != before.Mode {
		t.Fatalf("刷新不该改档位 / 口径 / 模式：之前 %+v，之后 %+v", before, after)
	}
	if tp, err := pg.GetTaskProfile(task.ID); err != nil || tp.Version != p.ToVersion || !snapshotIsCurrent(t, tp, def) {
		t.Fatalf("刷新后快照应是当前定义的内容：%+v %v", tp, err)
	}
	if n := switchRows(t, pg, task.ID); n != 2 {
		t.Fatalf("换一圈应写两行审计（去、回），实际 %d 行", n)
	}
	if notice, err := pg.TakeProfileSwitchNotice(task.ID); err != nil || notice != "" {
		t.Fatalf("换档告知应已被取走，实际 %q（%v）", notice, err)
	}

	again, err := refreshTask(pg, task.ID)
	if err != nil {
		t.Fatalf("第二次 refreshTask: %v", err)
	}
	if n := switchRows(t, pg, task.ID); !again.Already || n != 2 {
		t.Fatalf("已是当前内容时不应再换档、不应再写审计：%+v，审计 %d 行", again, n)
	}

	// 版本号不动、只改一条规则（3.5 那次改定义就是没升版本号）：照样要刷新。
	// 通用档 2026-12-10 起不启用只取证规则类，快照里没有这个键（omitempty）：取不到按 false 算。
	if _, err := pg.Exec(`UPDATE tasks SET profile_snapshot = jsonb_set(profile_snapshot, '{definition,rules,evidence_only}',
 to_jsonb(NOT COALESCE((profile_snapshot->'definition'->'rules'->>'evidence_only')::boolean, false))) WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	third, err := refreshTask(pg, task.ID)
	if err != nil {
		t.Fatalf("第三次 refreshTask: %v", err)
	}
	if n := switchRows(t, pg, task.ID); third.Already || n != 4 {
		t.Fatalf("版本号没变但内容变了也应刷新：%+v，审计 %d 行", third, n)
	}
	if tp, err := pg.GetTaskProfile(task.ID); err != nil || !snapshotIsCurrent(t, tp, def) {
		t.Fatalf("第三次刷新后快照应是当前定义的内容：%+v %v", tp, err)
	}

	if _, err := refreshTask(pg, 999999999); err == nil {
		t.Fatal("任务不存在应报错")
	}
}

func snapshotIsCurrent(t *testing.T, tp *db.TaskProfile, def *taskprofile.Definition) bool {
	t.Helper()
	same, err := sameSnapshot(tp.Snapshot, def)
	if err != nil {
		t.Fatalf("比对快照：%v", err)
	}
	return same
}

func switchRows(t *testing.T, pg *db.DB, taskID int64) int {
	t.Helper()
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM task_profile_switches WHERE task_id=$1`, taskID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// brokenWriter 模拟被掐断的标准输出（管道下游提前退出）。
type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// 结果写不出去要报错：不然下游（人、脚本）拿着半截结果，退出码却是 0。
func TestEmitFailsWhenStdoutIsBroken(t *testing.T) {
	if err := emit(json.NewEncoder(brokenWriter{}), plan{TaskID: 4}); err == nil {
		t.Fatal("标准输出写不出去时 emit 应报错")
	}
	var out bytes.Buffer
	if err := emit(json.NewEncoder(&out), plan{TaskID: 4}); err != nil || !strings.Contains(out.String(), `"task_id":4`) {
		t.Fatalf("正常输出应成功：%v %s", err, out.String())
	}
}
