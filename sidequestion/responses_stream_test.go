package sidequestion

import (
	"context"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// responsesStreamBody 是一段最小的 openai-responses 流：一个 output_text delta，收在 response.completed。
// 帧内 data: 前缀不能少，帧之间用空行分隔（sseScanner 按空行切帧）。
const responsesStreamBody = "event: response.output_text.delta\n" +
	`data: {"type":"response.output_text.delta","delta":"旁路回答"}` + "\n\n" +
	"event: response.completed\n" +
	`data: {"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":3,"output_tokens":2}}}` + "\n\n"

// TestAnswerAcceptsResponsesStream 钉住 openai-responses 适配器的流式回答：正文已经流式收到、
// 流正常收在 response.completed，就不该被判「模型响应中断」（以前适配器只 yield 带 StopReason 的
// SEMessageDelta、从不 yield SEMessageStop，Answer 以 SEMessageStop 为唯一完成信号，于是每条
// 流式 /btw 回答都 status=failed）。
func TestAnswerAcceptsResponsesStream(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(responsesStreamBody))
	}))
	defer srv.Close()

	p, err := llm.NewProvider(llm.Config{Format: llm.FormatOpenAIResponses, BaseURL: srv.URL, APIKey: "k", Model: "m"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := (SideQuestionService{p}).Answer(t.Context(), fixture(), true, nil)
	if err != nil {
		t.Fatalf("流式回答不该被判中断：%v", err)
	}
	if out.Text != "旁路回答" {
		t.Fatalf("正文 = %q", out.Text)
	}
	if out.Usage.InputTokens != 3 || out.Usage.OutputTokens != 2 {
		t.Fatalf("usage = %+v", out.Usage)
	}
}

// TestAnswerToleratesStopReasonOnDelta 是加固：即便某个适配器把完成信号只放在
// SEMessageDelta 的 StopReason 上（不补 SEMessageStop），Answer 也应当认它完成。
func TestAnswerToleratesStopReasonOnDelta(t *testing.T) {
	p := fakeProvider{stream: func(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		return func(y func(llm.StreamEvent, error) bool) {
			if !y(llm.StreamEvent{Type: llm.SETextDelta, Text: "答完了"}, nil) {
				return
			}
			y(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{InputTokens: 5}}, nil)
		}
	}}
	out, err := (SideQuestionService{p}).Answer(t.Context(), fixture(), true, nil)
	if err != nil {
		t.Fatalf("带 StopReason 的 SEMessageDelta 应当算完成：%v", err)
	}
	if out.Text != "答完了" || out.Usage.InputTokens != 5 {
		t.Fatalf("answer = %+v", out)
	}
}

// TestBoundProviderRecordsStreamThatEndsWithStopReasonDelta：capture 的完成判定同一口径——
// 快照里要留下这次回答，不能因为缺 SEMessageStop 就当成「没完成」丢掉。
func TestBoundProviderRecordsStreamThatEndsWithStopReasonDelta(t *testing.T) {
	var snapshots []Snapshot
	p := Bind(fakeProvider{stream: func(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		return func(y func(llm.StreamEvent, error) bool) {
			if !y(llm.StreamEvent{Type: llm.SETextDelta, Text: "记录我"}, nil) {
				return
			}
			y(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		}
	}}, Model{Model: "m"})
	ctx, deps := Attach(WithPublisher(t.Context(), func(s Snapshot) { snapshots = append(snapshots, s) }), Parent{ConversationID: 9}, harness.QueryDeps{}, p)
	for range deps.CallModel(ctx, fixture()) {
	}
	if len(snapshots) == 0 {
		t.Fatal("没有快照")
	}
	last := snapshots[len(snapshots)-1]
	if !strings.Contains(string(mustJSON(t, last)), "记录我") {
		t.Fatalf("流式回答没记进快照：%+v", last.Request.Messages)
	}
}
