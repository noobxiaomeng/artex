package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/sandbox"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

type taskHostsLookup func(taskID int64) ([]string, error)

// taskTrafficTools attributes model-facing traffic reads to the server-owned
// run context. A task_id supplied by the model is only a legacy filter input;
// it can never select another task's visibility scope.
func taskTrafficTools(base []actool.CoreTool, lookup taskHostsLookup) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(base))
	for _, tool := range base {
		if tool == nil {
			continue
		}
		switch tool.Name() {
		case "traffic_search", "traffic_get", "traffic_blob":
			out = append(out, &taskTrafficTool{CoreTool: tool, lookup: lookup})
		default:
			out = append(out, tool)
		}
	}
	return out
}

type taskTrafficTool struct {
	actool.CoreTool
	lookup taskHostsLookup
}

// boundTasksKey carries the tasks a run is bound to when they are not implied by
// the run itself: a merged trigger run covers several tasks although its
// interception context names only the first, and a follow-up turn of a
// conversation carries no trigger task at all.
type boundTasksKey struct{}

func withBoundTasks(ctx context.Context, taskIDs []int64) context.Context {
	return context.WithValue(ctx, boundTasksKey{}, taskIDs)
}

func boundTasksFrom(ctx context.Context) []int64 {
	taskIDs, _ := ctx.Value(boundTasksKey{}).([]int64)
	return taskIDs
}

// withBoundTask makes sure taskID is among the tasks the context is bound to:
// an existing list is kept and extended, an empty one starts with the task.
func withBoundTask(ctx context.Context, taskID int64) context.Context {
	bound := boundTasksFrom(ctx)
	if slices.Contains(bound, taskID) {
		return ctx
	}
	return withBoundTasks(ctx, append(slices.Clone(bound), taskID))
}

// rememberBoundRun adds the tasks to what this conversation's runs were bound
// to. It accumulates: a later run of the same conversation must not hide the
// tasks an earlier one handled, the same way the reports, retests and review
// runs recorded in it keep counting once the process has restarted.
func (s *Server) rememberBoundRun(conversationID int64, taskIDs []int64) {
	s.boundRunMu.Lock()
	defer s.boundRunMu.Unlock()
	if s.boundRunTasks == nil {
		s.boundRunTasks = map[int64][]int64{}
	}
	all := append(slices.Clone(s.boundRunTasks[conversationID]), taskIDs...)
	slices.Sort(all)
	s.boundRunTasks[conversationID] = slices.Compact(all)
}

func (s *Server) forgetBoundRun(conversationID int64) {
	s.boundRunMu.Lock()
	defer s.boundRunMu.Unlock()
	delete(s.boundRunTasks, conversationID)
}

// rememberRunTasks keeps, for the follow-up turns of this conversation, the
// tasks a starting run is bound to. A merged queue lists them all; a run bound
// to one task — a retest, asset mapping, a single-fire trigger — names it only
// in taskID. A run without any task (a human follow-up, an interval fire)
// changes nothing. The list lives in the in-process registry for this run and
// is saved on the conversation row for the turns that come after a restart.
func (s *Server) rememberRunTasks(conversationID, taskID int64, taskIDs []int64) {
	tasks := positiveTasks(taskIDs)
	if len(tasks) == 0 && taskID > 0 {
		tasks = []int64{taskID}
	}
	if len(tasks) == 0 {
		return
	}
	s.rememberBoundRun(conversationID, tasks)
	s.saveBoundRunTasks(conversationID, tasks)
}

// saveBoundRunTasks writes the tasks to the conversation row. A failure only
// costs the follow-up turns after a restart their binding: this process still
// has the registry, so the run itself is unaffected and the error is logged.
func (s *Server) saveBoundRunTasks(conversationID int64, taskIDs []int64) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if err := s.m.pg.AddConversationBoundTasks(conversationID, taskIDs); err != nil {
		log.Printf("[conv %d] 保存会话绑定的任务失败，重启后的追问轮可能读不回归属: %v", conversationID, err)
	}
}

func (s *Server) boundRunOf(conversationID int64) []int64 {
	s.boundRunMu.Lock()
	defer s.boundRunMu.Unlock()
	return s.boundRunTasks[conversationID]
}

// trafficRefusalKey marks a turn whose task scope could not be resolved: the
// traffic tools refuse rather than read as if this were a plain session.
type trafficRefusalKey struct{}

func withTrafficRefusal(ctx context.Context, reason string) context.Context {
	return context.WithValue(ctx, trafficRefusalKey{}, reason)
}

func trafficRefusalFrom(ctx context.Context) (string, bool) {
	reason, ok := ctx.Value(trafficRefusalKey{}).(string)
	return reason, ok && reason != ""
}

// positiveTasks drops the 0 an interval trigger carries in a merged queue: it
// belongs to no task and narrows nothing.
func positiveTasks(taskIDs []int64) []int64 {
	out := make([]int64, 0, len(taskIDs))
	for _, taskID := range taskIDs {
		if taskID > 0 {
			out = append(out, taskID)
		}
	}
	return out
}

// runTasksFrom names the tasks a run is bound to, as the server owns them. The
// explicit list wins (merged runs, follow-up turns). An engine run carries its
// task in agent.RunInfo. A conversation turn attached to a task is only tagged
// in the intercept task context — its sandbox may well be session-scoped — so a
// run with none of these is a plain session and stays unscoped.
func runTasksFrom(ctx context.Context) []int64 {
	if bound := boundTasksFrom(ctx); len(bound) > 0 {
		return positiveTasks(bound)
	}
	if taskID := agent.RunInfoFrom(ctx).TaskID; taskID > 0 {
		return []int64{taskID}
	}
	if taskID := intercept.TaskIDFromContext(ctx); taskID > 0 {
		return []int64{taskID}
	}
	return nil
}

// ownershipScope carries the tasks whose findings a conversation turn may
// rewrite: the ones its runs were started with. It is set even when it is
// empty — a plain session is not narrowed, whatever tasks it is merely
// associated with (see Server.conversationStartedTasks).
type ownershipScope struct {
	tasks []int64
}

type ownershipKey struct{}

func withOwnershipTasks(ctx context.Context, tasks []int64) context.Context {
	return context.WithValue(ctx, ownershipKey{}, ownershipScope{tasks: positiveTasks(tasks)})
}

// ownedTasksFrom names the tasks whose findings this run may rewrite. A
// conversation turn carries its scope explicitly (set, possibly empty); an
// engine run carries none and falls back to runTasksFrom.
func ownedTasksFrom(ctx context.Context) (tasks []int64, set bool) {
	scope, ok := ctx.Value(ownershipKey{}).(ownershipScope)
	if !ok {
		return runTasksFrom(ctx), false
	}
	return scope.tasks, true
}

// findingBelongsToRun reports whether a run may rewrite this finding: a run
// bound to tasks may only touch findings of those tasks, a run bound to no task
// (a plain session) is not narrowed. lookupErr is the error of reading the
// finding — one that could not be read is treated as not writable.
func findingBelongsToRun(f *db.DBFinding, tasks []int64, lookupErr error) error {
	if lookupErr != nil {
		return lookupErr
	}
	// The lookup reports "no such row" without an error; there is nothing to
	// rewrite then, whatever this run is bound to.
	if f == nil {
		return fmt.Errorf("这条发现已经不在了（可能刚被删除），不能在这里改它的报告")
	}
	if len(tasks) == 0 {
		return nil
	}
	if f.TaskID == nil || !slices.Contains(tasks, *f.TaskID) {
		return fmt.Errorf("这条发现不属于本轮会话绑定的任务，不能在这里改它的报告")
	}
	return nil
}

// The wrapper never parses or rewrites the model's arguments: the scope rides on
// ctx and the base tool reads it from there for every protocol.
func (t *taskTrafficTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if reason, ok := trafficRefusalFrom(ctx); ok {
		return actool.Errorf(reason), nil
	}
	tasks := runTasksFrom(ctx)
	if len(tasks) == 0 {
		if target, ok := sandbox.TargetFrom(ctx); ok && target.Scope == sandbox.ScopeTask {
			return actool.Errorf("任务流量归属缺失，已拒绝读取"), nil
		}
		return t.CoreTool.Call(ctx, in, tc)
	}
	if t.lookup == nil {
		return actool.Errorf("任务流量范围数据源不可用"), nil
	}
	scope := traffic.TaskScope{}
	for _, taskID := range tasks {
		hosts, err := t.lookup(taskID)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("读取任务流量范围失败: %v", err)), nil
		}
		scope.TaskIDs = append(scope.TaskIDs, strconv.FormatInt(taskID, 10))
		scope.Hosts = append(scope.Hosts, hosts...)
	}
	return t.CoreTool.Call(traffic.WithTaskScope(ctx, scope), in, tc)
}

func (m *Manager) taskTrafficTools(base []actool.CoreTool) []actool.CoreTool {
	return taskTrafficTools(base, func(taskID int64) ([]string, error) {
		if m == nil || m.assets == nil {
			return nil, fmt.Errorf("任务资产存储不可用")
		}
		return m.assets.HostsByTaskWithSources(taskID)
	})
}
