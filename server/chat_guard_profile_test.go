package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/taskprofile"
)

// 任务级会话（报告整理、漏洞复测、P3 事件触发）用的是 chatGuard。它必须和任务引擎的 Guard
// 一样带档位路径来源与范围闸门：带上任务的 ctx 会被判，不带任务的纯聊天不判。
// 用例都连隔离库。

// TestChatGuardPathGateJudgesTaskLinkedTurn 是接线用例：chatGuard 装了来源，且带任务的 ctx
// 读被禁技能目录的调用真的被拒；不带任务的会话同一份输入不判。
func TestChatGuardPathGateJudgesTaskLinkedTurn(t *testing.T) {
	skillRoot, _ := profilePathTestRoots(t)
	writeSkill(t, skillRoot, "fofa-src")
	m := profileContextTestManager(t)
	s := &Server{m: m}
	task := newProfileContextTask(t, m, nil, "redteam", "standard")
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task.ID)
	})
	g := s.chatGuard()
	if !g.HasProfilePathSource() {
		t.Fatal("chatGuard 应装上档位路径来源")
	}
	blockedPath := filepath.Join(skillRoot, "fofa-src", "SKILL.md")
	input, err := json.Marshal(map[string]string{"file_path": blockedPath})
	if err != nil {
		t.Fatal(err)
	}

	ctx := taskCtxWithID(mustParseTaskID(t, task.ID))
	blocked, msg, _ := g.Hooks().PreToolUse(ctx, "Read", input)
	if !blocked {
		t.Fatal("带任务的会话读被禁技能目录下的文件应被拦")
	}
	if !strings.Contains(msg, "fofa-src") {
		t.Fatalf("理由应点名被禁技能，got %q", msg)
	}

	blocked, msg, _ = g.Hooks().PreToolUse(context.Background(), "Read", input)
	if blocked {
		t.Fatalf("不带任务的会话不应被路径闸门拦，msg=%q", msg)
	}
}

// TestChatGuardScopeGateJudgesTaskLinkedTurn 范围闸门与任务引擎同一口径：SRC 档任务的会话里，
// 拿范围外地址当目标要被拒；范围内目标放行；不带任务的会话不判范围。
func TestChatGuardScopeGateJudgesTaskLinkedTurn(t *testing.T) {
	m := profileContextTestManager(t)
	s := &Server{m: m}
	task := newProfileContextTask(t, m, nil, "src", "standard")
	taskID := mustParseTaskID(t, task.ID)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task.ID)
	})
	// 先落一条判不了 api.corp.internal 的可判主机行，使 Check 落到 Out（而非 Unknown 放行）。
	if _, err := m.pg.Assets().AddAgentScope(taskID, "subdomain", "only-scope.example", "fixture", "agent"); err != nil {
		t.Fatal(err)
	}
	g := s.chatGuard()
	const tool = "mcp__probe__fetch"
	outOfScope := []byte(`{"command":"curl http://api.corp.internal/"}`)
	inScope := []byte(`{"command":"curl http://only-scope.example/"}`)

	ctx := taskCtxWithID(taskID)
	blocked, msg, _ := g.Hooks().PreToolUse(ctx, tool, outOfScope)
	if !blocked || !strings.Contains(msg, "不在本任务已登记范围内") {
		t.Fatalf("SRC 档任务的会话拿范围外地址当目标应被拒：blocked=%v msg=%q", blocked, msg)
	}
	if blocked, msg, _ = g.Hooks().PreToolUse(ctx, tool, inScope); blocked {
		t.Fatalf("范围内目标应放行，msg=%q", msg)
	}
	if blocked, msg, _ = g.Hooks().PreToolUse(context.Background(), tool, outOfScope); blocked {
		t.Fatalf("不带任务的会话不判范围，msg=%q", msg)
	}
}

// TestConversationTurnContextCarriesTaskForGates 一轮会话的 ctx 要带上任务号（闸门据此知道判哪个
// 任务）和档位 Runtime；不挂任务的会话两样都不带；快照读不到时报错，由调用方拒绝这一轮。
func TestConversationTurnContextCarriesTaskForGates(t *testing.T) {
	m := profileContextTestManager(t)
	s := &Server{m: m}
	task := newProfileContextTask(t, m, nil, "src", "standard")
	taskID := mustParseTaskID(t, task.ID)
	conv := &db.Conversation{ID: 1, AgentKey: "retester"}

	ctx, err := s.conversationTurnContext(context.Background(), conv, taskID)
	if err != nil {
		t.Fatalf("挂了任务的会话准备 ctx: %v", err)
	}
	if got := intercept.TaskIDFromContext(ctx); got != taskID {
		t.Fatalf("会话 ctx 的任务号 = %d, want %d", got, taskID)
	}
	if taskprofile.RuntimeFrom(ctx) == nil {
		t.Fatal("会话 ctx 应带任务的档位 Runtime")
	}

	ctx, err = s.conversationTurnContext(context.Background(), &db.Conversation{ID: 2}, 0)
	if err != nil {
		t.Fatalf("不挂任务的会话准备 ctx: %v", err)
	}
	if intercept.TaskIDFromContext(ctx) != 0 || taskprofile.RuntimeFrom(ctx) != nil {
		t.Fatal("不挂任务的会话不应带任务号或档位 Runtime")
	}

	// 快照读不到时 profileRuntimeForTask 会沿用本进程最后一次成功的快照；清掉缓存才会真的报错。
	lastProfileRuntime.Delete(task.ID)
	if _, err := m.pg.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.conversationTurnContext(context.Background(), conv, taskID); err == nil {
		t.Fatal("档位快照读不到时应报错")
	}
}
