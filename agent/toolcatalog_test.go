package agent

import (
	"context"
	"encoding/json"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// TestBuiltinToolSeeds ensures the catalog builds from a nil-store ToolSet without
// panicking, has stable keys, unions agent bindings, and carries real descriptions.
func TestBuiltinToolSeeds(t *testing.T) {
	seeds := BuiltinToolSeeds()
	if len(seeds) == 0 {
		t.Fatal("no seeds")
	}
	byKey := map[string]ToolSeed{}
	for _, s := range seeds {
		if s.Key == "" || s.Desc == "" {
			t.Errorf("seed %q missing key/desc", s.Key)
		}
		byKey[s.Key] = s
	}
	// record_fact is bound to worker (also mainagent, which can log confirmed facts).
	rf, ok := byKey["record_fact"]
	hasWorker := false
	for _, a := range rf.Agents {
		if a == "worker" {
			hasWorker = true
		}
	}
	if !ok || !hasWorker {
		t.Errorf("record_fact agents = %v, want to include worker", rf.Agents)
	}
	// add_task_scope is bound to the planner (deliberate scope widening).
	if ts, ok := byKey["add_task_scope"]; !ok || len(ts.Agents) == 0 {
		t.Errorf("add_task_scope not seeded / has no agent binding: %v", ts.Agents)
	}
	// SDK generic tools (incl. sleep, now part of DefaultTools) are deliberately NOT
	// seeded — every agent owns them; they flow through ToolResolve untouched.
	for _, k := range []string{"Bash", "Read", "Write", "Edit", "Grep", "sleep"} {
		if _, ok := byKey[k]; ok {
			t.Errorf("SDK tool %q should not be seeded", k)
		}
	}
	// conclude_no_high_impact 只在「只做中高危」的任务进规划器的运行期工具表，但目录里照常登记并默认
	// 绑 planner：没有 tools 行的工具在管理页看不见、停不了，描述也改不了。reason 必填。
	c, ok := byKey["conclude_no_high_impact"]
	if !ok || len(c.Agents) != 1 || c.Agents[0] != "planner" {
		t.Errorf("conclude_no_high_impact agents = %v, want exactly [planner]", c.Agents)
	}
	var required []string
	if ok {
		required, _ = c.Schema["required"].([]string)
	}
	if len(required) != 1 || required[0] != "reason" {
		t.Errorf("conclude_no_high_impact required = %v, want [reason]", required)
	}
}

// TestDecorateToolInjectsDefaults verifies a schema "default" fills a missing param
// before the underlying handler runs, and an explicitly-provided value is kept.
func TestDecorateToolInjectsDefaults(t *testing.T) {
	var seen map[string]any
	base := actool.Build(actool.Spec{
		Name: "probe", Description: "orig",
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			_ = json.Unmarshal(in, &seen)
			return actool.Text("ok"), nil
		},
	})
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"limit": map[string]any{"type": "integer", "description": "n", "default": float64(3)},
		"q":     map[string]any{"type": "string", "description": "query"},
	}}
	dec := DecorateTool(base, "new desc", schema)
	if dec.Description() != "new desc" {
		t.Errorf("description = %q", dec.Description())
	}

	// limit omitted → default 3 injected; q kept.
	if _, err := dec.Call(context.Background(), json.RawMessage(`{"q":"x"}`), nil); err != nil {
		t.Fatal(err)
	}
	if seen["limit"] != float64(3) || seen["q"] != "x" {
		t.Errorf("injected = %v, want limit=3 q=x", seen)
	}

	// limit provided → default does NOT override.
	if _, err := dec.Call(context.Background(), json.RawMessage(`{"limit":9}`), nil); err != nil {
		t.Fatal(err)
	}
	if seen["limit"] != float64(9) {
		t.Errorf("limit = %v, want 9 (no override)", seen["limit"])
	}
}

// TestDecorateToolNullInputWithDefaults：模型把整个入参发成字面量 null 时，
// json.Unmarshal("null", &m) 会把非 nil map 置成 nil，随后写缺省值会 panic
// （assignment to entry in nil map），被 guardPanic 兜成一条 tool_error、工具不执行。
func TestDecorateToolNullInputWithDefaults(t *testing.T) {
	var seen json.RawMessage
	base := actool.Build(actool.Spec{
		Name: "probe", Description: "orig",
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			seen = in
			return actool.Text("ok"), nil
		},
	})
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"limit": map[string]any{"type": "integer", "description": "n", "default": float64(3)},
	}}
	dec := DecorateTool(base, "new desc", schema)
	res, err := dec.Call(context.Background(), json.RawMessage(`null`), nil)
	if err != nil {
		t.Fatalf("字面量 null 不该让工具失败：%v", err)
	}
	if res.IsError {
		t.Fatalf("字面量 null 不该回 tool_error：%q", res.Flatten())
	}
	var got map[string]any
	if err := json.Unmarshal(seen, &got); err != nil {
		t.Fatalf("handler 拿到的入参不是 JSON 对象：%v (%s)", err, seen)
	}
	if got["limit"] != float64(3) {
		t.Fatalf("缺省值没注入：%v", got)
	}
}
