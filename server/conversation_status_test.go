package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestConversationListRunningState(t *testing.T) {
	s, _ := newRetestServer(t)
	var ids []int64
	for _, key := range []string{"auto", "reporter", "retester"} {
		c, err := s.m.pg.CreateConversation(key, "runtime status test", nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, c.ID)
	}
	t.Cleanup(func() {
		s.chatMu.Lock()
		clear(s.chatBusy)
		s.chatMu.Unlock()
		for _, id := range ids {
			_, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, id)
		}
	})
	check := func(want map[int64]bool) {
		t.Helper()
		w := retestRequest(s.pgListConversations, http.MethodGet, 0, "")
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body)
		}
		var body struct {
			Conversations []conversationListItem `json:"conversations"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, item := range body.Conversations {
			if expected, ok := want[item.ID]; ok {
				found++
				if item.Running != expected || item.Title != "runtime status test" {
					t.Fatalf("conversation %d: running=%v want=%v title=%q", item.ID, item.Running, expected, item.Title)
				}
			}
		}
		if found != len(want) {
			t.Fatalf("found %d of %d conversations", found, len(want))
		}
	}
	check(map[int64]bool{ids[0]: false, ids[1]: false, ids[2]: false})
	s.chatMu.Lock()
	s.chatBusy[s.convBusyKey(ids[1])] = true
	s.chatBusy[s.convBusyKey(ids[2])] = true
	s.chatBusy["unrelated-task"] = true
	s.chatMu.Unlock()
	check(map[int64]bool{ids[0]: false, ids[1]: true, ids[2]: true})
	s.chatMu.Lock()
	clear(s.chatBusy)
	s.chatMu.Unlock()
	check(map[int64]bool{ids[0]: false, ids[1]: false, ids[2]: false})
}

// TestConversationProfileErrorFailsQueuedCaseReviewRun（复核笔误）：conversationProfileError
// 收尾 finding_case_review_runs 时用的合法状态是 queued/running/done/failed（默认 queued），
// 没有 pending。档位拒绝这一轮时，一条「还在排队」的整理记录也必须被一并封成 failed，
// 否则它会永远停在 queued（旧 SQL 写成 state IN ('running','pending')，漏了 queued）。
func TestConversationProfileErrorFailsQueuedCaseReviewRun(t *testing.T) {
	s, _ := newRetestServer(t)
	conv, err := s.m.pg.CreateConversation(db.FindingRetestAgentKey, "档位拒绝收尾 case review", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })

	if _, err := s.m.pg.Exec(`INSERT INTO finding_case_review_runs(conversation_id,task_id,state) VALUES($1,NULL,'queued')`, conv.ID); err != nil {
		t.Fatal(err)
	}

	s.conversationProfileError(conv, "档位快照读不到")

	var state, errText string
	if err := s.m.pg.QueryRow(`SELECT state,error FROM finding_case_review_runs WHERE conversation_id=$1`, conv.ID).Scan(&state, &errText); err != nil {
		t.Fatalf("读取整理记录: %v", err)
	}
	if state != "failed" {
		t.Fatalf("排队中的整理记录未被封成 failed（漏了 queued 分支）：state=%q", state)
	}
	if errText == "" {
		t.Fatal("封存整理记录没有写入错误原因")
	}
}
