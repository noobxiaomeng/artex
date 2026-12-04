package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// 全员轮转 on a task's own LLM chain. These tests flip global settings, so none
// of them calls t.Parallel (see setLLMPoolSettings).

const rotateUnboundRole = "rotate-unbound-role"

// taskRotateFixture is a task whose chain is p1 → p2 → p3 (cursor p1) — plus
// whatever extra names are given, appended in order — each profile backed by a
// scripted provider that answers with its own name. The switch is a global
// setting: a fixture built with rotate off turns it off for the earlier fixtures
// of the same test as well, so build those last.
type taskRotateFixture struct {
	s       *Server
	m       *Manager
	task    *Task
	ids     []int64
	prov    []*scriptedLLMProvider
	runtime *taskLLMRuntime
}

func newTaskRotateFixture(t *testing.T, poolOn, rotate bool, extra ...string) *taskRotateFixture {
	t.Helper()
	m := newTestManager(t, t.TempDir())
	restore := setLLMPoolSettings(t, m.pg, poolOn, false, rotate)
	s := &Server{m: m, provByProfile: map[int64]*provEntry{}, engine: NewEngine(m)}
	f := &taskRotateFixture{s: s, m: m}
	t.Cleanup(func() {
		if f.task != nil {
			_, _ = m.DeleteTask(f.task.ID, DeleteTaskOptions{})
		}
		for _, id := range f.ids {
			_ = m.pg.DeleteProfile(id)
		}
		restore()
	})
	stamp := time.Now().UnixNano()
	for i, name := range append([]string{"p1", "p2", "p3"}, extra...) {
		p := &db.LLMProfile{
			Name: fmt.Sprintf("rotate-task-%d-%s", stamp, name), Format: "openai",
			Model: "m-" + name, APIKey: "k-" + name,
		}
		id, err := m.pg.SaveProfile(p)
		if err != nil {
			t.Fatal(err)
		}
		f.ids = append(f.ids, id)
		f.prov = append(f.prov, &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: name}}})
		s.provByProfile[id] = &provEntry{prov: f.prov[i], cfg: agent.Config{Model: "m-" + name, Stream: true}}
	}
	task, err := m.CreateTaskWithOptions("rotate chain", "rotate goal", db.TaskCreateOptions{
		LLMProfileIDs: append([]int64(nil), f.ids...),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.task = task
	f.runtime = &taskLLMRuntime{s: s, taskID: task.ID, agentKey: rotateUnboundRole}
	return f
}

// boundRole returns a runtime for a fresh agent bound to p3: a binding is a
// deliberate choice of model, so this runtime must never rotate.
func (f *taskRotateFixture) boundRole(t *testing.T) *taskLLMRuntime {
	t.Helper()
	key := fmt.Sprintf("rotate_bound_%d", time.Now().UnixNano())
	if _, err := f.m.pg.CreateAgent(key, key, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.m.pg.DeleteAgent(key) })
	if _, err := f.m.pg.Exec("UPDATE agents SET llm_profile_id=$2, enabled=true WHERE key=$1", key, f.ids[2]); err != nil {
		t.Fatal(err)
	}
	return &taskLLMRuntime{s: f.s, taskID: f.task.ID, agentKey: key}
}

func (f *taskRotateFixture) taskNum(t *testing.T) int64 {
	t.Helper()
	n, err := parseTaskID(f.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (f *taskRotateFixture) storedTask(t *testing.T) *db.Task {
	t.Helper()
	pt, err := f.m.pg.GetTask(f.taskNum(t))
	if err != nil || pt == nil {
		t.Fatalf("load task: %v", err)
	}
	return pt
}

func (f *taskRotateFixture) setCfg(i int, cfg agent.Config) {
	f.s.provByProfile[f.ids[i]].cfg = cfg
}

// name returns the stored name of chain profile i.
func (f *taskRotateFixture) name(t *testing.T, i int) string {
	t.Helper()
	p, err := f.m.pg.ProfileByID(f.ids[i])
	if err != nil || p == nil {
		t.Fatalf("profile %d: %v", i, err)
	}
	return p.Name
}

// fail makes profile i answer every request with err and nothing before it —
// a quota error comes back with the HTTP status, before any event.
func (f *taskRotateFixture) fail(i int, err error) {
	f.prov[i].events = nil
	f.prov[i].err = err
}

// pickIndex resolves the leading profile once and reports it as the profile's
// index in the chain. Unlike picks it does not look at selection.profileID — the
// pinned and bound paths leave that zero on purpose — but it insists the pick
// was not a rotation, since neither path can rotate.
func (f *taskRotateFixture) pickIndex(t *testing.T, rt *taskLLMRuntime) int {
	t.Helper()
	sel, err := rt.current()
	if err != nil {
		t.Fatalf("pick: %v", err)
	}
	if sel.rotated {
		t.Fatal("pick was flagged rotated")
	}
	for i, prov := range f.prov {
		if llm.Provider(prov) == sel.provider {
			return i
		}
	}
	t.Fatalf("pick: a provider from outside the chain")
	return -1
}

// picks resolves the leading profile n times and reports each pick as the
// profile's index in the chain (0 = the cursor) plus whether it was rotated.
func (f *taskRotateFixture) picks(t *testing.T, rt *taskLLMRuntime, n int) (idx []int, rotated []bool) {
	t.Helper()
	for range n {
		sel, err := rt.current()
		if err != nil {
			t.Fatalf("pick %d: %v", len(idx), err)
		}
		i := -1
		for j, prov := range f.prov {
			if llm.Provider(prov) == sel.provider {
				i = j
			}
		}
		if i < 0 || sel.profileID != f.ids[i] {
			t.Fatalf("pick %d: profile %d with an unrelated provider", len(idx), sel.profileID)
		}
		idx = append(idx, i)
		rotated = append(rotated, sel.rotated)
	}
	return idx, rotated
}

// stream runs one request through the runtime and returns the text it answered
// with.
func (f *taskRotateFixture) stream(t *testing.T, rt *taskLLMRuntime) string {
	t.Helper()
	events, err := collectTaskLLMStream(rt.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("events=%+v, want one text delta", events)
	}
	return events[0].Text
}

func (f *taskRotateFixture) activities(kind string) []db.Activity {
	acts, _, err := f.task.Store.ActivityList(nil, 0, 200)
	if err != nil {
		return nil
	}
	var out []db.Activity
	for _, a := range acts {
		if a.Kind == kind {
			out = append(out, a)
		}
	}
	return out
}

// The lead moves down the chain from the cursor, wraps around, and starts over —
// the first request after the switch turns on still goes to the cursor.
func TestTaskChainRotateLeadsInTurnFromTheCursor(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	idx, rotated := f.picks(t, f.runtime, 7)

	if want := []int{0, 1, 2, 0, 1, 2, 0}; !slices.Equal(idx, want) {
		t.Fatalf("lead order = %v, want %v", idx, want)
	}
	for i, r := range rotated {
		if r != (idx[i] != 0) {
			t.Fatalf("pick %d (profile %d): rotated=%v", i, idx[i], r)
		}
	}
}

func TestTaskChainDoesNotRotateWhenSwitchOff(t *testing.T) {
	f := newTaskRotateFixture(t, true, false)
	idx, rotated := f.picks(t, f.runtime, 5)
	if want := []int{0, 0, 0, 0, 0}; !slices.Equal(idx, want) {
		t.Fatalf("lead order = %v, want %v", idx, want)
	}
	if slices.Contains(rotated, true) {
		t.Fatalf("picks were flagged rotated with the switch off: %v", rotated)
	}
}

// The switch only means something while failover itself is on.
func TestTaskChainDoesNotRotateWhilePoolOff(t *testing.T) {
	f := newTaskRotateFixture(t, false, true)
	idx, _ := f.picks(t, f.runtime, 5)
	if want := []int{0, 0, 0, 0, 0}; !slices.Equal(idx, want) {
		t.Fatalf("lead order = %v, want %v", idx, want)
	}
}

// A profile that ran out of quota leaves the rotation; the rest keep taking turns.
func TestTaskChainRotateSkipsExhaustedMembers(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	if tr, err := f.m.pg.MarkTaskLLMProfileQuotaExhausted(f.taskNum(t), f.ids[1], "insufficient_quota"); err != nil || tr.Advanced {
		t.Fatalf("mark p2: transition=%+v err=%v", tr, err)
	}
	idx, _ := f.picks(t, f.runtime, 4)
	if want := []int{0, 2, 0, 2}; !slices.Equal(idx, want) {
		t.Fatalf("lead order = %v, want %v", idx, want)
	}
}

// A profile that cannot build a provider never leads: rotation must not turn a
// request the cursor would have served into a failure. It is left out of the
// rotation like one that ran out of quota.
func TestTaskChainRotateSkipsProfilesThatCannotServe(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	usable := f.prov[1]
	f.s.provByProfile[f.ids[1]] = &provEntry{jev: true}
	idx, _ := f.picks(t, f.runtime, 6)
	if want := []int{0, 2, 0, 2, 0, 2}; !slices.Equal(idx, want) {
		t.Fatalf("lead order = %v, want %v", idx, want)
	}
	if usable.calls != 0 {
		t.Fatalf("p2 was called %d times, want none", usable.calls)
	}
	resolved, err := f.s.resolveTaskRoleLLM(f.task, rotateUnboundRole)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{f.name(t, 0), f.name(t, 2)}; !slices.Equal(resolved.Rotating, want) {
		t.Fatalf("rotating = %v, want %v", resolved.Rotating, want)
	}
}

// The rotation starts at the cursor and only moves forward, like the cursor
// itself: profiles before the cursor are not revived.
func TestTaskChainRotateStartsAtTheCursor(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	if err := f.m.pg.ReplaceTaskLLMProfiles(f.taskNum(t), f.ids, f.ids[1]); err != nil {
		t.Fatal(err)
	}
	idx, rotated := f.picks(t, f.runtime, 4)
	if want := []int{1, 2, 1, 2}; !slices.Equal(idx, want) {
		t.Fatalf("lead order = %v, want %v", idx, want)
	}
	if want := []bool{false, true, false, true}; !slices.Equal(rotated, want) {
		t.Fatalf("rotated flags = %v, want %v (the cursor itself is never a rotated pick)", rotated, want)
	}
}

// One candidate left = nothing to rotate: plain cursor behavior.
func TestTaskChainRotateWithOneCandidateIsPlainCursor(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	if err := f.m.pg.ReplaceTaskLLMProfiles(f.taskNum(t), f.ids, f.ids[2]); err != nil {
		t.Fatal(err)
	}
	idx, rotated := f.picks(t, f.runtime, 3)
	if want := []int{2, 2, 2}; !slices.Equal(idx, want) {
		t.Fatalf("lead order = %v, want %v", idx, want)
	}
	if slices.Contains(rotated, true) {
		t.Fatalf("single candidate was flagged rotated: %v", rotated)
	}
	resolved, err := f.s.resolveTaskRoleLLM(f.task, rotateUnboundRole)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Rotating != nil {
		t.Fatalf("single candidate: rotating = %v, want none", resolved.Rotating)
	}
}

// An exhausted chain is a persisted end cursor — rotation must not repair it.
func TestTaskChainRotateKeepsExhaustedChainExhausted(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	for _, id := range f.ids {
		if _, err := f.m.pg.MarkTaskLLMProfileQuotaExhausted(f.taskNum(t), id, "insufficient_quota"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.runtime.current(); !isTaskLLMChainExhausted(err) {
		t.Fatalf("err = %v, want chain exhausted", err)
	}
}

// A pinned slot and a bound agent are deliberate choices of model: neither rotates.
func TestTaskChainRotateSkipsPinnedAndBoundRoles(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)

	pinnedID := f.ids[1]
	pinned := &taskLLMRuntime{s: f.s, taskID: f.task.ID, agentKey: rotateUnboundRole, pinProfileID: &pinnedID}
	idx := []int{}
	for range 5 {
		idx = append(idx, f.pickIndex(t, pinned))
	}
	if !slices.Equal(idx, []int{1, 1, 1, 1, 1}) {
		t.Fatalf("pinned role: idx=%v", idx)
	}

	bound := f.boundRole(t)
	idx = nil
	for range 5 {
		idx = append(idx, f.pickIndex(t, bound))
	}
	if !slices.Equal(idx, []int{2, 2, 2, 2, 2}) {
		t.Fatalf("bound role: idx=%v", idx)
	}
}

// The turn position is tied to the chain as it was: edit the chain (here: move
// the cursor to p2) and the next request leads with the new cursor, not with
// whatever the old count happened to point at.
func TestTaskChainRotateRestartsAtTheCursorWhenTheChainIsEdited(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	if idx, _ := f.picks(t, f.runtime, 1); !slices.Equal(idx, []int{0}) {
		t.Fatalf("first pick = %v, want the cursor", idx)
	}
	if err := f.m.pg.ReplaceTaskLLMProfiles(f.taskNum(t), f.ids, f.ids[1]); err != nil {
		t.Fatal(err)
	}
	idx, _ := f.picks(t, f.runtime, 3)
	if want := []int{1, 2, 1}; !slices.Equal(idx, want) {
		t.Fatalf("lead order after the edit = %v, want %v (restart at the new cursor)", idx, want)
	}
}

// An exhausted chain has no cursor: the per-run settings must neither rotate nor
// dereference it, and fall back to the old resolution (no global LLM here → zeros).
func TestTaskChainRunSettingsSurviveExhaustedChain(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	for _, id := range f.ids {
		if _, err := f.m.pg.MarkTaskLLMProfileQuotaExhausted(f.taskNum(t), id, "insufficient_quota"); err != nil {
			t.Fatal(err)
		}
	}
	if f.runtime.nonStreaming() || f.runtime.maxTokens() != 0 {
		t.Fatalf("exhausted chain: nonStreaming=%v maxTokens=%d, want false / 0",
			f.runtime.nonStreaming(), f.runtime.maxTokens())
	}
}

// A rotated leader that runs out of quota leaves the rotation — the cursor does
// not move, so there is no switch — and the very request that found out is
// served by the cursor.
func TestTaskLLMStreamRotatedLeaderQuotaLeavesTheRotation(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	if got := f.stream(t, f.runtime); got != "p1" {
		t.Fatalf("first request answered by %q, want p1", got)
	}
	f.fail(1, errors.New("openai: status 402: insufficient_quota"))

	if got := f.stream(t, f.runtime); got != "p1" {
		t.Fatalf("request that hit p2's quota answered by %q, want the cursor p1", got)
	}
	pt := f.storedTask(t)
	if pt.ActiveLLMProfileID == nil || *pt.ActiveLLMProfileID != f.ids[0] {
		t.Fatalf("cursor moved to %v after a rotated leader ran out", pt.ActiveLLMProfileID)
	}
	chain, err := f.m.pg.TaskLLMProfiles(f.taskNum(t))
	if err != nil || len(chain) != 3 || chain[1].Status != "quota_exhausted" || chain[0].Status != "ready" || chain[2].Status != "ready" {
		t.Fatalf("chain after p2 ran out: %+v err=%v", chain, err)
	}
	switches := f.activities("llm_switch")
	if len(switches) != 1 || !strings.Contains(switches[0].Summary, "移出轮转") || strings.Contains(switches[0].Summary, "切换到") {
		t.Fatalf("activities = %+v, want one 「已移出轮转」 and no switch", switches)
	}
	// Automatic, about p2 only: nothing was switched to, the cursor stayed.
	var meta llmActivityMetadata
	if err := json.Unmarshal(switches[0].Metadata, &meta); err != nil {
		t.Fatalf("activity metadata: %v", err)
	}
	audit := meta.LLMTransition
	if audit.Mode != "automatic" || audit.Next != nil || audit.Previous == nil || audit.Previous.ID != f.ids[1] ||
		!strings.Contains(audit.Reason, "insufficient_quota") {
		t.Fatalf("activity metadata = %+v, want an automatic report about p2 with no next profile", audit)
	}

	// p2 is never picked again; p1 and p3 take turns.
	if got := f.stream(t, f.runtime); got != "p3" {
		t.Fatalf("third request answered by %q, want p3", got)
	}
	f.stream(t, f.runtime)
	f.stream(t, f.runtime)
	if f.prov[0].calls != 3 || f.prov[1].calls != 1 || f.prov[2].calls != 2 {
		t.Fatalf("calls p1=%d p2=%d p3=%d, want 3/1/2", f.prov[0].calls, f.prov[1].calls, f.prov[2].calls)
	}
}

// When the cursor itself runs out of quota the old behavior is intact: the
// cursor advances, the switch is announced, and the request is retried on the
// new cursor before the rotation resumes.
func TestTaskLLMStreamCursorLeaderQuotaAdvancesAsBefore(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	f.fail(0, errors.New("openai: status 402: insufficient_quota"))

	if got := f.stream(t, f.runtime); got != "p2" {
		t.Fatalf("request answered by %q, want the new cursor p2", got)
	}
	pt := f.storedTask(t)
	if pt.ActiveLLMProfileID == nil || *pt.ActiveLLMProfileID != f.ids[1] {
		t.Fatalf("cursor = %v, want p2", pt.ActiveLLMProfileID)
	}
	switches := f.activities("llm_switch")
	if len(switches) != 1 || !strings.Contains(switches[0].Summary, "切换到") || strings.Contains(switches[0].Summary, "移出轮转") {
		t.Fatalf("activities = %+v, want one switch and no 「已移出轮转」", switches)
	}
	if got := f.stream(t, f.runtime); got != "p3" {
		t.Fatalf("next request answered by %q, want the rotation to go on with p3", got)
	}
}

// Four in the chain, so "start over at the cursor" and "keep counting" land in
// different places: after p2 drops out, the request that found out must be
// served by the cursor (p1), not by the fourth profile.
func TestTaskLLMStreamRotatedLeaderQuotaRestartsAtTheCursor(t *testing.T) {
	f := newTaskRotateFixture(t, true, true, "p4")
	if got := f.stream(t, f.runtime); got != "p1" {
		t.Fatalf("first request answered by %q, want p1", got)
	}
	f.fail(1, errors.New("openai: status 402: insufficient_quota"))
	if got := f.stream(t, f.runtime); got != "p1" {
		t.Fatalf("request that hit p2's quota answered by %q, want the cursor p1", got)
	}
	// The rotation then carries on from there.
	for _, want := range []string{"p3", "p4", "p1"} {
		if got := f.stream(t, f.runtime); got != want {
			t.Fatalf("request answered by %q, want %s", got, want)
		}
	}
}

// A run's request may be served by any rotating member, so the per-run settings
// take the strictest one: non-streaming if any member needs it, the smallest
// output cap any member sets. Without rotation — switch off, pinned, bound —
// they follow the one profile the run actually uses.
func TestTaskChainRotateTakesTheStrictestRunSettings(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	// p2 only works non-streaming with a cap of 500; p3 streams with a cap of 800.
	// The smallest cap comes first, so "last one wins" would give the wrong answer.
	f.setCfg(1, agent.Config{Model: "m-p2", Stream: false, MaxTokens: 500})
	f.setCfg(2, agent.Config{Model: "m-p3", Stream: true, MaxTokens: 800})
	if !f.runtime.nonStreaming() || f.runtime.maxTokens() != 500 {
		t.Fatalf("rotating run: nonStreaming=%v maxTokens=%d, want true / 500", f.runtime.nonStreaming(), f.runtime.maxTokens())
	}

	// Nothing stricter to take: every member streams and none sets a cap.
	plain := newTaskRotateFixture(t, true, true)
	if plain.runtime.nonStreaming() || plain.runtime.maxTokens() != 0 {
		t.Fatalf("all-streaming rotation: nonStreaming=%v maxTokens=%d, want false / 0",
			plain.runtime.nonStreaming(), plain.runtime.maxTokens())
	}

	// Pinned and bound roles run on p3 alone: p3's own settings.
	pinnedID := f.ids[2]
	pinned := &taskLLMRuntime{s: f.s, taskID: f.task.ID, agentKey: rotateUnboundRole, pinProfileID: &pinnedID}
	for name, rt := range map[string]*taskLLMRuntime{"pinned": pinned, "bound": f.boundRole(t)} {
		if rt.nonStreaming() || rt.maxTokens() != 800 {
			t.Fatalf("%s run: nonStreaming=%v maxTokens=%d, want p3's own false / 800", name, rt.nonStreaming(), rt.maxTokens())
		}
	}

	// Switch off: the cursor's own settings, even though p2 is stricter. This
	// fixture comes last — the switch is global, so it turns rotation off for f too.
	off := newTaskRotateFixture(t, true, false)
	off.setCfg(1, agent.Config{Model: "m-p2", Stream: false, MaxTokens: 500})
	if off.runtime.nonStreaming() || off.runtime.maxTokens() != 0 {
		t.Fatalf("switch off: nonStreaming=%v maxTokens=%d, want the cursor's own false / 0",
			off.runtime.nonStreaming(), off.runtime.maxTokens())
	}
}

// The resolution shown next to sessions names the profiles that take turns, so
// the UI can say "rotating" instead of claiming one profile serves everything.
func TestTaskLLMResolutionNamesTheRotatingProfiles(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	resolved, err := f.s.resolveTaskRoleLLM(f.task, rotateUnboundRole)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Source != "task_chain" || resolved.Name != f.name(t, 0) {
		t.Fatalf("resolved = %+v, want the cursor via task_chain", resolved)
	}
	if want := []string{f.name(t, 0), f.name(t, 1), f.name(t, 2)}; !slices.Equal(resolved.Rotating, want) {
		t.Fatalf("rotating = %v, want %v", resolved.Rotating, want)
	}
	if _, err := f.m.pg.MarkTaskLLMProfileQuotaExhausted(f.taskNum(t), f.ids[1], "insufficient_quota"); err != nil {
		t.Fatal(err)
	}
	resolved, err = f.s.resolveTaskRoleLLM(f.task, rotateUnboundRole)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{f.name(t, 0), f.name(t, 2)}; !slices.Equal(resolved.Rotating, want) {
		t.Fatalf("rotating after p2 ran out = %v, want %v", resolved.Rotating, want)
	}

	off := newTaskRotateFixture(t, true, false)
	resolved, err = off.s.resolveTaskRoleLLM(off.task, rotateUnboundRole)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Rotating != nil {
		t.Fatalf("switch off: rotating = %v, want none", resolved.Rotating)
	}
}

// rotatedLeaderCase is one way a request can end whose leader reported quota
// exhaustion: a rotated leader leaves the rotation (reported as such), the
// cursor advancing goes through the switch announcement as before, a stale
// result (the chain was replaced mid-request) reports nothing, a chain that
// ended meanwhile is reported as exhausted.
type rotatedLeaderCase struct {
	name             string
	rotated          bool
	transition       db.TaskLLMTransition
	wantSwitches     int
	wantLeftRotation int
	chainExhausted   bool
}

func rotatedLeaderCases() []rotatedLeaderCase {
	cursor, advancedTo := int64(11), int64(22)
	return []rotatedLeaderCase{
		{"rotated leader ran out", true, db.TaskLLMTransition{PreviousProfileID: 22, NextProfileID: &cursor}, 0, 1, false},
		{"cursor advanced", false, db.TaskLLMTransition{PreviousProfileID: 11, NextProfileID: &advancedTo, Advanced: true}, 1, 0, false},
		{"stale", true, db.TaskLLMTransition{PreviousProfileID: 22, Stale: true}, 0, 0, false},
		// Stale alone must be what silences the report, not the missing next
		// profile that comes with it today.
		{"stale naming a next profile", true, db.TaskLLMTransition{PreviousProfileID: 22, NextProfileID: &cursor, Stale: true}, 0, 0, false},
		{"chain ended meanwhile", true, db.TaskLLMTransition{PreviousProfileID: 22, ChainExhausted: true}, 0, 0, true},
	}
}

// exerciseRotatedLeader runs one request whose leader fails with quota
// exhaustion before yielding anything, through call, and checks what the hooks
// were told and how the request ended.
func exerciseRotatedLeader(t *testing.T, tc rotatedLeaderCase, call func(taskLLMStreamHooks) error) {
	t.Helper()
	leader := &scriptedLLMProvider{err: errors.New("status 402: insufficient_quota")}
	cursor := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "cursor"}}}
	leading := true
	switches, leftRotation := 0, 0
	hooks := taskLLMStreamHooks{
		current: func() (taskLLMSelection, error) {
			if leading {
				return taskLLMSelection{profileID: 22, provider: leader, rotated: tc.rotated}, nil
			}
			return taskLLMSelection{profileID: 11, provider: cursor}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			leading = false
			return tc.transition, nil
		},
		transition: func(taskLLMSelection, db.TaskLLMTransition, error) { switches++ },
		rotatedOut: func(taskLLMSelection, db.TaskLLMTransition, error) { leftRotation++ },
	}
	err := call(hooks)
	if tc.chainExhausted {
		if !isTaskLLMChainExhausted(err) {
			t.Fatalf("err = %v, want chain exhausted", err)
		}
	} else if err != nil || leader.calls != 1 || cursor.calls != 1 {
		t.Fatalf("leader.calls=%d cursor.calls=%d err=%v, want the cursor's answer after one failed attempt",
			leader.calls, cursor.calls, err)
	}
	if switches != tc.wantSwitches || leftRotation != tc.wantLeftRotation {
		t.Fatalf("switches=%d leftRotation=%d, want %d/%d", switches, leftRotation, tc.wantSwitches, tc.wantLeftRotation)
	}
}

// Both request loops — streaming and non-streaming — report it the same way.
func TestTaskLLMStreamReportsRotatedLeaderLeavingRotation(t *testing.T) {
	for _, tc := range rotatedLeaderCases() {
		t.Run(tc.name, func(t *testing.T) {
			exerciseRotatedLeader(t, tc, func(hooks taskLLMStreamHooks) error {
				events, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks))
				if err == nil && (len(events) != 1 || events[0].Text != "cursor") {
					t.Fatalf("events=%+v, want the cursor's answer", events)
				}
				return err
			})
		})
	}
}

func TestTaskLLMCompleteReportsRotatedLeaderLeavingRotation(t *testing.T) {
	for _, tc := range rotatedLeaderCases() {
		t.Run(tc.name, func(t *testing.T) {
			exerciseRotatedLeader(t, tc, func(hooks taskLLMStreamHooks) error {
				msg, _, _, err := completeTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks)
				if err == nil && msg.Text() != "cursor" {
					t.Fatalf("text=%q, want the cursor's answer", msg.Text())
				}
				return err
			})
		})
	}
}

// callCounts renders how often each chain profile was called, for messages.
func (f *taskRotateFixture) callCounts() string {
	parts := make([]string, len(f.prov))
	for i, prov := range f.prov {
		parts[i] = fmt.Sprintf("p%d=%d", i+1, prov.calls)
	}
	return strings.Join(parts, " ")
}

// rotateStatusErr is the error a provider returns for an HTTP status.
func rotateStatusErr(code int) error {
	return fmt.Errorf("openai: status %d: upstream says no", code)
}

// onCallProvider runs before the wrapped provider answers.
type onCallProvider struct {
	before func()
	llm.Provider
}

func (p onCallProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.before()
	return p.Provider.Stream(ctx, req)
}

func (p onCallProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.before()
	return p.Provider.Complete(ctx, req)
}

// 全员轮转的「失败仍沿顺序回落」也落在任务链上：值得回落的失败（失效的 key、5xx、连接
// 失败）把本次请求交给轮转顺序里的下一个成员重放。游标、各配置的状态、轮转位置都不动，
// 也不发活动——这不是切换，只是这一次换了个人应答。每个成员在一次请求里最多因为非额度
// 失败试一次。两个请求循环（流式 / 非流式）行为一致，所以每种情形各跑一遍。
type rotateFailoverCase struct {
	name string
	// rotate is the state the fixture's switch is left in.
	rotate bool
	setup  func(t *testing.T, f *taskRotateFixture)
	// answered is the profile that answers the request; "" when it must fail
	// with an error containing errText.
	answered string
	errText  string
	// calls is how often each chain profile was called once the request is over.
	calls []int
}

func rotateFailoverCases() []rotateFailoverCase {
	return []rotateFailoverCase{
		{
			name:     "失效的 key 沿顺序回落到下一个成员",
			rotate:   true,
			setup:    func(_ *testing.T, f *taskRotateFixture) { f.fail(0, rotateStatusErr(401)) },
			answered: "p2",
			calls:    []int{1, 1, 0},
		},
		{
			name:   "同一个成员重试用完才回落",
			rotate: true,
			setup: func(t *testing.T, f *taskRotateFixture) {
				f.setCfg(0, agent.Config{Model: "m-p1", Stream: true, Retry: agent.RetryConfig{StreamAttempts: 1, StreamInterval: time.Millisecond}})
				f.fail(0, rotateStatusErr(503))
			},
			answered: "p2",
			calls:    []int{2, 1, 0},
		},
		{
			name:   "顺序到头就绕回游标",
			rotate: true,
			setup: func(t *testing.T, f *taskRotateFixture) {
				f.stream(t, f.runtime) // p1
				f.stream(t, f.runtime) // p2 —— 下一个请求轮到 p3 当链首
				f.fail(2, rotateStatusErr(404))
			},
			answered: "p1",
			calls:    []int{2, 1, 1},
		},
		{
			name:   "一开始就建不出客户端的成员不在回落顺序里",
			rotate: true,
			setup: func(_ *testing.T, f *taskRotateFixture) {
				f.s.provByProfile[f.ids[1]].jev = true
				f.fail(0, rotateStatusErr(401))
			},
			answered: "p3",
			calls:    []int{1, 0, 1},
		},
		{
			name:   "请求进行中变得不可用的成员跳过",
			rotate: true,
			setup: func(_ *testing.T, f *taskRotateFixture) {
				f.fail(0, rotateStatusErr(401))
				// p2 is usable when the request starts and not any more by the time
				// p1 has failed.
				f.s.provByProfile[f.ids[0]].prov = onCallProvider{
					before:   func() { f.s.provByProfile[f.ids[1]].jev = true },
					Provider: f.prov[0],
				}
			},
			answered: "p3",
			calls:    []int{1, 0, 1},
		},
		{
			name:    "坏请求照旧上抛：400",
			rotate:  true,
			setup:   func(_ *testing.T, f *taskRotateFixture) { f.fail(0, rotateStatusErr(400)) },
			errText: "status 400",
			calls:   []int{1, 0, 0},
		},
		{
			name:   "限流照旧上抛：429",
			rotate: true,
			setup: func(_ *testing.T, f *taskRotateFixture) {
				f.setCfg(0, agent.Config{Model: "m-p1", Stream: true, Retry: agent.RetryConfig{StreamAttempts: -1}})
				f.fail(0, rotateStatusErr(429))
			},
			errText: "status 429",
			calls:   []int{1, 0, 0},
		},
		{
			name:    "开关关着不回落",
			rotate:  false,
			setup:   func(_ *testing.T, f *taskRotateFixture) { f.fail(0, rotateStatusErr(401)) },
			errText: "status 401",
			calls:   []int{1, 0, 0},
		},
		{
			name:   "全都失败就把最后一个错误上抛，每个成员只试一次",
			rotate: true,
			setup: func(_ *testing.T, f *taskRotateFixture) {
				for i := range f.prov {
					f.fail(i, fmt.Errorf("p%d down: status 401", i+1))
				}
			},
			errText: "p3 down",
			calls:   []int{1, 1, 1},
		},
	}
}

// assertRotatedFailover checks one request's outcome, that nothing about the
// task's failover state moved, and how often each profile was called.
func assertRotatedFailover(t *testing.T, f *taskRotateFixture, tc rotateFailoverCase, text string, err error) {
	t.Helper()
	switch {
	case tc.answered == "" && err == nil:
		t.Fatalf("request was answered by %q, want an error containing %q", text, tc.errText)
	case tc.answered == "" && !strings.Contains(err.Error(), tc.errText):
		t.Fatalf("error = %v, want it to contain %q", err, tc.errText)
	case tc.answered != "" && err != nil:
		t.Fatalf("request failed: %v, want %s to answer", err, tc.answered)
	case tc.answered != "" && text != tc.answered:
		t.Fatalf("request answered by %q, want %s", text, tc.answered)
	}
	if switches := f.activities("llm_switch"); len(switches) != 0 {
		t.Fatalf("a fallback was announced as a switch: %+v", switches)
	}
	pt := f.storedTask(t)
	if pt.ActiveLLMProfileID == nil || *pt.ActiveLLMProfileID != f.ids[0] {
		t.Fatalf("cursor = %v, want it to stay on p1", pt.ActiveLLMProfileID)
	}
	chain, err := f.m.pg.TaskLLMProfiles(f.taskNum(t))
	if err != nil || len(chain) != len(f.ids) {
		t.Fatalf("load chain: %v (len %d)", err, len(chain))
	}
	for i, entry := range chain {
		if entry.ProfileID != f.ids[i] || entry.Status != "ready" {
			t.Fatalf("chain entry %d = profile %d %s, want profile %d ready", i, entry.ProfileID, entry.Status, f.ids[i])
		}
	}
	for i, want := range tc.calls {
		if f.prov[i].calls != want {
			t.Fatalf("calls = %s, want profile %d called %d times", f.callCounts(), i, want)
		}
	}
}

func TestTaskLLMStreamRotatedLeaderFallsBackAlongTheTurn(t *testing.T) {
	for _, tc := range rotateFailoverCases() {
		t.Run(tc.name, func(t *testing.T) {
			f := newTaskRotateFixture(t, true, tc.rotate)
			tc.setup(t, f)
			events, err := collectTaskLLMStream(f.runtime.Stream(context.Background(), llm.CompletionRequest{}))
			text := ""
			if len(events) == 1 {
				text = events[0].Text
			}
			assertRotatedFailover(t, f, tc, text, err)
		})
	}
}

func TestTaskLLMCompleteRotatedLeaderFallsBackAlongTheTurn(t *testing.T) {
	for _, tc := range rotateFailoverCases() {
		t.Run(tc.name, func(t *testing.T) {
			f := newTaskRotateFixture(t, true, tc.rotate)
			tc.setup(t, f)
			msg, _, _, err := f.runtime.Complete(context.Background(), llm.CompletionRequest{})
			assertRotatedFailover(t, f, tc, msg.Text(), err)
		})
	}
}

// Falling back is not a turn of the rotation: once the failed member is back,
// the next request is led by whoever was next anyway.
func TestTaskChainRotateFailoverKeepsTheTurnPosition(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	f.fail(0, rotateStatusErr(401))
	if got := f.stream(t, f.runtime); got != "p2" {
		t.Fatalf("request answered by %q, want the fallback p2", got)
	}
	f.prov[0].events = []llm.StreamEvent{{Type: llm.SETextDelta, Text: "p1"}}
	f.prov[0].err = nil
	for i, want := range []string{"p2", "p3", "p1"} {
		if got := f.stream(t, f.runtime); got != want {
			t.Fatalf("request %d after the fallback answered by %q, want %s", i+1, got, want)
		}
	}
}

// A failure after output has reached the caller is never replayed — the request
// may already have driven tool execution.
func TestTaskLLMStreamDoesNotReplayOnceOutputWasDelivered(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	f.prov[0].events = []llm.StreamEvent{{Type: llm.SETextDelta, Text: "p1 started"}}
	f.prov[0].err = rotateStatusErr(401)

	events, err := collectTaskLLMStream(f.runtime.Stream(context.Background(), llm.CompletionRequest{}))
	if err == nil || !strings.Contains(err.Error(), "status 401") {
		t.Fatalf("err = %v, want p1's failure to reach the caller", err)
	}
	if len(events) != 1 || events[0].Text != "p1 started" {
		t.Fatalf("events = %+v, want the text p1 delivered and nothing else", events)
	}
	if calls := f.callCounts(); calls != "p1=1 p2=0 p3=0" {
		t.Fatalf("calls = %s, want no other member tried", calls)
	}
}

// A cancelled request is the caller stopping, not a member failure: nobody else
// is tried.
func TestTaskLLMStreamCancelledRequestDoesNotFallBack(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	f.fail(0, context.DeadlineExceeded)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := collectTaskLLMStream(f.runtime.Stream(ctx, llm.CompletionRequest{}))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the provider's error as-is", err)
	}
	if calls := f.callCounts(); calls != "p1=1 p2=0 p3=0" {
		t.Fatalf("calls = %s, want no fallback on a cancelled request", calls)
	}
}

// A fallback member that runs out of quota leaves the rotation the way a leader
// does: the request finishes on the cursor, and the member is not tried again.
func TestTaskLLMStreamFallbackMemberQuotaLeavesTheRotation(t *testing.T) {
	f := newTaskRotateFixture(t, true, true)
	f.stream(t, f.runtime) // p1 —— 下一个请求轮到 p2 当链首
	f.fail(1, rotateStatusErr(401))
	f.fail(2, errors.New("openai: status 402: insufficient_quota"))

	if got := f.stream(t, f.runtime); got != "p1" {
		t.Fatalf("request answered by %q, want the cursor p1 after p2 failed and p3 ran out", got)
	}
	chain, err := f.m.pg.TaskLLMProfiles(f.taskNum(t))
	if err != nil || len(chain) != 3 || chain[0].Status != "ready" || chain[1].Status != "ready" || chain[2].Status != "quota_exhausted" {
		t.Fatalf("chain = %+v err=%v, want p1 and p2 ready, p3 exhausted", chain, err)
	}
	switches := f.activities("llm_switch")
	if len(switches) != 1 || !strings.Contains(switches[0].Summary, "移出轮转") {
		t.Fatalf("activities = %+v, want p3's quota alone reported", switches)
	}
	var meta llmActivityMetadata
	if err := json.Unmarshal(switches[0].Metadata, &meta); err != nil {
		t.Fatalf("activity metadata: %v", err)
	}
	if audit := meta.LLMTransition; audit.Previous == nil || audit.Previous.ID != f.ids[2] || !strings.Contains(audit.Reason, "insufficient_quota") {
		t.Fatalf("activity metadata = %+v, want an automatic report about p3's quota", audit)
	}
	// Next request: p2 leads again (p3 is gone, so the turn is p1 ↔ p2), fails the
	// same way, and falls back on the cursor.
	if got := f.stream(t, f.runtime); got != "p1" {
		t.Fatalf("next request answered by %q, want p1 again", got)
	}
	if calls := f.callCounts(); calls != "p1=3 p2=2 p3=1" {
		t.Fatalf("calls = %s, want p1=3 p2=2 p3=1", calls)
	}
}
