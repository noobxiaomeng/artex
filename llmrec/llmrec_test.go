package llmrec

import (
	"context"
	"iter"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/google/uuid"
)

type completeProvider struct{}

func (completeProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (completeProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{
		Role: llm.RoleAssistant,
		Content: []llm.ContentBlock{
			{Type: llm.BlockThinking, Thinking: "reasoning"},
			llm.TextBlock("answer"),
		},
	}, "stop", llm.Usage{InputTokens: 7, OutputTokens: 3}, nil
}

func TestTaskIDContextUsesExplicitRegistryID(t *testing.T) {
	ctx := WithTaskID(context.Background(), " 42 ")
	if got := TaskIDFrom(ctx); got != "42" {
		t.Fatalf("TaskIDFrom()=%q want 42", got)
	}
	if got := TaskIDFrom(WithTaskID(ctx, "   ")); got != "42" {
		t.Fatalf("blank task id should preserve parent context, got %q", got)
	}
	if got := TaskIDFrom(nil); got != "" {
		t.Fatalf("nil context returned %q", got)
	}
}

func TestParseSessionFallbackIsExplorationScoped(t *testing.T) {
	taskID, worker, intentID := parseSession("exp12-worker-i99")
	if taskID != "12" || worker != "worker" || intentID != 99 {
		t.Fatalf("parseSession()=(%q,%q,%d)", taskID, worker, intentID)
	}
	if taskID, worker, intentID := parseSession("not-a-task"); taskID != "" || worker != "" || intentID != 0 {
		t.Fatalf("unexpected non-session parse: (%q,%q,%d)", taskID, worker, intentID)
	}
	if _, _, intentID := parseSession("exp3-planner"); intentID != 0 {
		t.Fatalf("planner lane should carry no intent id, got %d", intentID)
	}
}

func TestCompleteForwardsAtomicResponse(t *testing.T) {
	recorder := Wrap(completeProvider{}, nil, "model", "profile", "", "", func() bool { return false })
	msg, stopReason, usage, err := recorder.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	if got := msg.Text(); got != "answer" {
		t.Fatalf("Complete() text=%q want answer", got)
	}
	if stopReason != "stop" {
		t.Fatalf("Complete() stop reason=%q want stop", stopReason)
	}
	if usage.InputTokens != 7 || usage.OutputTokens != 3 {
		t.Fatalf("Complete() usage=%+v", usage)
	}
}

type meteredStreamProvider struct{ completeProvider }

func (meteredStreamProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 23}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 5}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

// unmeteredProvider 的调用没有任何 token：没有 model 时 Recorder 连 llm_usage 行都不写。
type unmeteredProvider struct{ completeProvider }

func (unmeteredProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant}, "stop", llm.Usage{}, nil
}

func TestUsageSinkFiresOncePerMeteredCall(t *testing.T) {
	var got []llm.Usage
	ctx := WithUsageSink(t.Context(), func(u llm.Usage) { got = append(got, u) })
	recorder := Wrap(completeProvider{}, nil, "model", "profile", "", "", func() bool { return false })
	if _, _, _, err := recorder.Complete(ctx, llm.CompletionRequest{}); err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	if len(got) != 1 || got[0] != (llm.Usage{InputTokens: 7, OutputTokens: 3}) {
		t.Fatalf("Complete: sinks got %+v, want exactly one call with 7/3", got)
	}
	got = nil
	stream := Wrap(meteredStreamProvider{}, nil, "model", "profile", "", "", func() bool { return false })
	for range stream.Stream(ctx, llm.CompletionRequest{}) {
	}
	if len(got) != 1 || got[0] != (llm.Usage{InputTokens: 23, OutputTokens: 5}) {
		t.Fatalf("Stream: sinks got %+v, want exactly one call with the accumulated 23/5", got)
	}
}

func TestUsageSinkFiresOnceWhenConsumerCancelsMidStream(t *testing.T) {
	var got []llm.Usage
	ctx, cancel := context.WithCancel(WithUsageSink(t.Context(), func(u llm.Usage) { got = append(got, u) }))
	defer cancel()
	recorder := Wrap(meteredStreamProvider{}, nil, "model", "profile", "", "", func() bool { return false })
	for event, err := range recorder.Stream(ctx, llm.CompletionRequest{}) {
		if err != nil {
			t.Fatal(err)
		}
		if event.Type == llm.SEMessageDelta {
			cancel()
			break // 消费者中途退出：已收到的用量仍然要交给出口，且只交一次。
		}
	}
	if len(got) != 1 || got[0] != (llm.Usage{InputTokens: 23, OutputTokens: 5}) {
		t.Fatalf("sinks got %+v, want exactly one call with the 23/5 delivered before cancelling", got)
	}
}

func TestUsageSinkSkipsUnmeteredCall(t *testing.T) {
	var got []llm.Usage
	ctx := WithUsageSink(t.Context(), func(u llm.Usage) { got = append(got, u) })
	recorder := Wrap(unmeteredProvider{}, nil, "", "profile", "", "", func() bool { return false })
	if _, _, _, err := recorder.Complete(ctx, llm.CompletionRequest{}); err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("a call that is not metered must not reach the sinks, got %+v", got)
	}
}

func TestUsageSinksStackAndNilIsNoop(t *testing.T) {
	var first, second int
	ctx := WithUsageSink(t.Context(), func(llm.Usage) { first++ })
	ctx = WithUsageSink(ctx, func(llm.Usage) { second++ })
	if WithUsageSink(ctx, nil) != ctx {
		t.Fatal("a nil sink must return the context unchanged")
	}
	if sinks := UsageSinksFrom(t.Context()); len(sinks) != 0 {
		t.Fatalf("a context without sinks returned %d", len(sinks))
	}
	recorder := Wrap(completeProvider{}, nil, "model", "profile", "", "", func() bool { return false })
	if _, _, _, err := recorder.Complete(ctx, llm.CompletionRequest{}); err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	if first != 1 || second != 1 {
		t.Fatalf("stacked sinks fired %d / %d times, want 1 / 1", first, second)
	}
}

// 计量表只记计量调用：没有 model 也没有 token 的调用不写 llm_usage 行——进不了表的也进不了预算账本。
func TestUnmeteredCallWritesNoUsageRow(t *testing.T) {
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	defer pg.Close()
	profile := "btw-unmetered-" + uuid.NewString()
	recorder := Wrap(unmeteredProvider{}, pg, "", profile, "", "", func() bool { return false })
	if _, _, _, err := recorder.Complete(t.Context(), llm.CompletionRequest{}); err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	var count int
	err = pg.QueryRow(`SELECT count(*) FROM llm_usage WHERE profile_name=$1`, profile).Scan(&count)
	if err != nil || count != 0 {
		t.Fatalf("不计量的调用不该写 llm_usage 行：count=%d err=%v", count, err)
	}
}

// llmrec 没有 TestMain，所以用测试级探针：缺 DSN / 库名不对时必须失败而不是跳过。
// 目标测试是下面那条真正的 DB 用例，探针只借它的名字起子进程。
func TestLLMRecRefusesMissingDSN(t *testing.T) {
	dbtest.ProveRefusesMissingDSN(t, "TestSideUsageRecordedOnceOnConsumerCancellation")
}

func TestLLMRecRefusesNonTestDatabase(t *testing.T) {
	dbtest.ProveRefusesNonTestDatabase(t, "TestSideUsageRecordedOnceOnConsumerCancellation")
}

func TestSideUsageRecordedOnceOnConsumerCancellation(t *testing.T) {
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	defer pg.Close()
	for _, early := range []bool{false, true} {
		profile := "btw-metering-" + uuid.NewString()
		ctx, cancel := context.WithCancel(transcript.WithSessionID(t.Context(), "exp0-btw-test"))
		recorder := Wrap(meteredStreamProvider{}, pg, "fixture", profile, "", "", func() bool { return false })
		for event, err := range recorder.Stream(ctx, llm.CompletionRequest{}) {
			if err != nil {
				t.Fatal(err)
			}
			if early && event.Type == llm.SEMessageDelta {
				cancel()
				break // Consumer exits before the provider can return a cancellation event.
			}
		}
		cancel()
		var count, input, output int
		var worker, status string
		err = pg.QueryRow(`SELECT count(*),max(input_tokens),max(output_tokens),max(worker),max(status)
FROM llm_usage WHERE profile_name=$1`, profile).Scan(&count, &input, &output, &worker, &status)
		_, _ = pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile)
		if err != nil {
			t.Fatal(err)
		}
		wantStatus := "ok"
		if early {
			wantStatus = "error"
		}
		if count != 1 || input != 23 || output != 5 || worker != "btw" || status != wantStatus {
			t.Fatalf("early=%v: count=%d usage=%d/%d worker=%q status=%q", early, count, input, output, worker, status)
		}
	}
}
