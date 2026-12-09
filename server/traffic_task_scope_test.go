package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/sandbox"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// The wrapper never parses or rewrites the model's arguments: whatever shape
// they have reaches the base tool byte for byte. Visibility rides on ctx, so a
// task_id supplied by the model cannot select another task's scope.
func TestTaskTrafficToolsPassInputThroughUnchanged(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{name: "object with a foreign task_id", input: `{"host":"target.example","task_id":"20"}`},
		{name: "non http", input: `{"protocol":"tcp","task_id":"20","limit":10}`},
		{name: "null", input: `null`},
		{name: "empty", input: ``},
		{name: "array", input: `[]`},
	}
	var asked []int64
	lookup := func(taskID int64) ([]string, error) {
		asked = append(asked, taskID)
		return []string{"target.example"}, nil
	}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 10})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := actool.Build(actool.Spec{
				Name: "traffic_search",
				Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
					if string(in) != tt.input {
						return actool.Errorf(fmt.Sprintf("input rewritten to %q", in)), nil
					}
					return actool.Text("reached"), nil
				},
			})
			tools := taskTrafficTools([]actool.CoreTool{base}, lookup)
			result, err := tools[0].Call(ctx, json.RawMessage(tt.input), nil)
			if err != nil {
				t.Fatal(err)
			}
			if result.IsError || result.Flatten() != "reached" {
				t.Fatalf("input %q: result=%q", tt.input, result.Flatten())
			}
		})
	}
	if len(asked) != len(tests) {
		t.Fatalf("hosts looked up %d times, want once per call", len(asked))
	}
	for _, taskID := range asked {
		if taskID != 10 {
			t.Fatalf("hosts looked up for task %d, want the run's task 10", taskID)
		}
	}
}

// runTasksFrom is the single place that decides which tasks a run is bound to.
func TestRunTasksFromPrefersBoundTasksThenRunInfoThenInterceptContext(t *testing.T) {
	tests := []struct {
		name string
		ctx  context.Context
		want []int64
	}{
		{name: "plain session", ctx: context.Background(), want: nil},
		{
			name: "conversation turn tagged with its task",
			ctx:  intercept.WithTaskContext(context.Background(), "10", "chat", nil),
			want: []int64{10},
		},
		{
			name: "engine run wins over the intercept tag",
			ctx:  intercept.WithTaskContext(agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 10}), "20", "worker", nil),
			want: []int64{10},
		},
		{
			name: "merged run lists every bound task",
			ctx:  withBoundTasks(intercept.WithTaskContext(context.Background(), "10", "reporter", nil), []int64{10, 20}),
			want: []int64{10, 20},
		},
		{
			// A follow-up turn on a session-level sandbox has no other task signal.
			name: "single bound task",
			ctx:  withBoundTasks(context.Background(), []int64{10}),
			want: []int64{10},
		},
		{
			name: "an interval trigger in a merged queue carries no task",
			ctx:  withBoundTasks(context.Background(), []int64{0, 20}),
			want: []int64{20},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := runTasksFrom(tt.ctx); !slices.Equal(got, tt.want) {
				t.Fatalf("runTasksFrom = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestTaskTrafficToolsRequireValidTaskAttribution(t *testing.T) {
	base := actool.Build(actool.Spec{
		Name: "traffic_get",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("must not reach base tool"), nil
		},
	})
	lookup := func(int64) ([]string, error) { return nil, errors.New("synthetic scope failure") }
	tools := taskTrafficTools([]actool.CoreTool{base}, lookup)
	tests := []struct {
		name string
		ctx  context.Context
	}{
		{
			name: "task sandbox without task id",
			ctx:  sandbox.WithTarget(context.Background(), sandbox.Target{Scope: sandbox.ScopeTask, OwnerID: "10"}),
		},
		{
			name: "host lookup failure",
			ctx:  agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 10}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := tools[0].Call(tt.ctx, json.RawMessage(`{"id":"exchange-1"}`), nil)
			if err != nil || !result.IsError || strings.Contains(result.Flatten(), "must not reach") {
				t.Fatalf("result=%q err=%v", result.Flatten(), err)
			}
		})
	}
}

func TestTaskTrafficToolsLeaveNonTaskContextUntouched(t *testing.T) {
	base := actool.Build(actool.Spec{
		Name: "traffic_blob",
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if string(in) != `{"hash":"abc"}` {
				return actool.Errorf("non-task input changed"), nil
			}
			return actool.Text("session allowed"), nil
		},
	})
	tools := taskTrafficTools([]actool.CoreTool{base}, func(int64) ([]string, error) {
		t.Fatal("non-task context must not query task hosts")
		return nil, nil
	})
	ctx := sandbox.WithTarget(context.Background(), sandbox.Target{Scope: sandbox.ScopeSession, OwnerID: "chat-1"})
	result, err := tools[0].Call(ctx, json.RawMessage(`{"hash":"abc"}`), nil)
	if err != nil || result.IsError || result.Flatten() != "session allowed" {
		t.Fatalf("result=%q err=%v", result.Flatten(), err)
	}
}

func recordNetFlows(t *testing.T, tr *traffic.Traffic, taskIDs ...string) {
	t.Helper()
	for _, taskID := range taskIDs {
		if err := tr.RecordNetFlow(traffic.NetFlowRecord{ID: "net-" + taskID, TS: 1, Protocol: "tcp", DstHost: "shared.example", SandboxScope: "task", SandboxOwnerID: taskID}); err != nil {
			t.Fatal(err)
		}
	}
}

func trafficToolNamed(t *testing.T, tools []actool.CoreTool, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("tool %s not wrapped", name)
	return nil
}

// A conversation attached to a task runs in a session-scoped sandbox, so it has
// no task in agent.RunInfo; the turn is still marked with the task it belongs to.
func TestTaskTrafficToolsScopeTaskAttachedConversation(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	recordNetFlows(t, tr, "10", "20")
	tools := taskTrafficTools(tr.Tools(), func(int64) ([]string, error) {
		return []string{"shared.example"}, nil
	})
	ctx := sandbox.WithTarget(context.Background(), sandbox.Target{Scope: sandbox.ScopeSession, OwnerID: "conv-1"})
	ctx = intercept.WithTaskContext(ctx, "10", "chat", nil)

	result, err := trafficToolNamed(t, tools, "traffic_search").Call(ctx, json.RawMessage(`{"protocol":"tcp","task_id":"20"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := result.Flatten(); !strings.Contains(got, "net-10") || strings.Contains(got, "net-20") {
		t.Fatalf("task-attached conversation escaped its task: %s", got)
	}
}

// A merged trigger run is bound to several tasks at once; its turn context is
// tagged with only the first one, so the full list travels beside it.
func TestTaskTrafficToolsScopeMergedRunToEveryBoundTask(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	recordNetFlows(t, tr, "10", "20", "30")
	var asked []int64
	tools := taskTrafficTools(tr.Tools(), func(taskID int64) ([]string, error) {
		asked = append(asked, taskID)
		return []string{"shared.example"}, nil
	})
	ctx := sandbox.WithTarget(context.Background(), sandbox.Target{Scope: sandbox.ScopeSession, OwnerID: "conv-2"})
	ctx = intercept.WithTaskContext(ctx, "10", "reporter", nil)
	ctx = withBoundTasks(ctx, []int64{10, 20})

	result, err := trafficToolNamed(t, tools, "traffic_search").Call(ctx, json.RawMessage(`{"protocol":"tcp"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := result.Flatten(); !strings.Contains(got, "net-10") || !strings.Contains(got, "net-20") || strings.Contains(got, "net-30") {
		t.Fatalf("merged run scope = %s", got)
	}
	if !slices.Equal(asked, []int64{10, 20}) {
		t.Fatalf("hosts looked up for %v, want every bound task", asked)
	}
}
