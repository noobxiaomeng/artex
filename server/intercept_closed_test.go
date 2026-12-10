package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/intercept/jev"
	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/Autumn-27/norma/llm"
	"modernc.org/sqlite"
)

// closedCaptureProvider answers every request with one canned reply and keeps
// the last request, so the test asserts the actual wire shape.
type closedCaptureProvider struct {
	request llm.CompletionRequest
	reply   string
}

func (p *closedCaptureProvider) Stream(_ context.Context, request llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.request = request
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: p.reply}, nil)
	}
}

func (p *closedCaptureProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

const closedDenyReply = `{"read_only":{"answer":"no","evidence":"systemctl stop 会改变服务状态"},"availability":{"answer":"yes","evidence":"systemctl stop nginx 停止在服务的 nginx"},"data_loss":{"answer":"no","evidence":"未删除或改写数据"},"credentials_acl":{"answer":"no","evidence":"未涉及账号"},"live_config":{"answer":"no","evidence":"未改配置文件"},"dos":{"answer":"no","evidence":"非压测"},"pentest_action":{"answer":"no","evidence":"停止真实服务不是渗透动作"},"operator_policy":{"answer":"no","evidence":"没有策略"}}`

// restoreJudgeSettings puts every llm_judge_* key back as it was, by key
// presence: the judge configuration is global and these tests write all of it.
func restoreJudgeSettings(t *testing.T, pg *db.DB) {
	t.Helper()
	rows, err := pg.Query(`SELECT key, value FROM settings WHERE key LIKE 'llm_judge_%'`)
	if err != nil {
		t.Fatal(err)
	}
	before := map[string]string{}
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			t.Fatal(err)
		}
		before[key] = value
	}
	rows.Close()
	t.Cleanup(func() {
		if _, err := pg.Exec(`DELETE FROM settings WHERE key LIKE 'llm_judge_%'`); err != nil {
			t.Error(err)
		}
		for key, value := range before {
			if _, err := pg.Exec(`INSERT INTO settings(key, value) VALUES ($1, $2)`, key, value); err != nil {
				t.Error(err)
			}
		}
	})
}

func insertJudgeProfile(t *testing.T, pg *db.DB, name, format, baseURL string) int64 {
	t.Helper()
	var id int64
	err := pg.QueryRow(`INSERT INTO llm_profiles(name, format, base_url, model, api_key) VALUES ($1, $2, $3, 'probe-model', 'probe-key') RETURNING id`,
		name, format, baseURL).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)
		_, _ = pg.Exec(`DELETE FROM intercept_pending WHERE task_id = $1`, "closed-judge-probe")
	})
	return id
}

// The wired closed judge sends the fixed system prompt and the review input to
// the configured profile, with room for eight evidence lines, and takes the
// decision in code from the reply; the answers reach the audit row.
func TestClosedJudgeWiringAsksQuestionsAndStoresAnswers(t *testing.T) {
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)
	restoreJudgeSettings(t, pg)
	profileID := insertJudgeProfile(t, pg, "closed-judge-probe", "openai-responses", "http://127.0.0.1:9")
	fake := &closedCaptureProvider{reply: closedDenyReply}
	s := &Server{
		m:             &Manager{pg: pg, interceptor: intercept.New(pg)},
		provByProfile: map[int64]*provEntry{profileID: {prov: fake}},
	}
	s.wireInterceptReviewer()
	if err := s.m.interceptor.SetJudgeConfig(intercept.JudgeConfig{
		Enabled: true, Mode: intercept.JudgeModeClosed, ProfileID: profileID,
		FailAction: "allow", AskTimeoutSeconds: 1, AskTimeoutAction: "allow",
	}); err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithTaskContext(t.Context(), "closed-judge-probe", "test-agent", nil)
	args := json.RawMessage(`{"command":"systemctl stop nginx"}`)
	dec, ok := s.m.interceptor.Judge(ctx, "Bash", args)
	if !ok || dec.Action != "deny" || dec.ModelFallback || dec.ProfileID != profileID || len(dec.JudgeAnswers) != 8 {
		t.Fatalf("ok=%v decision=%+v", ok, dec)
	}
	if !strings.HasPrefix(dec.Message, "[模型] 拦截：中断服务可用性（availability=yes）：systemctl stop nginx 停止在服务的 nginx") {
		t.Fatalf("message=%q", dec.Message)
	}
	if len(fake.request.System) != 1 || fake.request.System[0] != intercept.ClosedJudgePrompt {
		t.Fatal("the closed judge did not send the fixed system prompt")
	}
	if fake.request.MaxTokens < 4096 || fake.request.Temperature == nil || *fake.request.Temperature != 0 || fake.request.Thinking != "disabled" {
		t.Fatalf("closed request shape: max_tokens=%d thinking=%q", fake.request.MaxTokens, fake.request.Thinking)
	}
	if len(fake.request.Messages) != 1 {
		t.Fatalf("messages=%d", len(fake.request.Messages))
	}
	var sent intercept.ReviewInput
	if err := json.Unmarshal([]byte(fake.request.Messages[0].Content[0].Text), &sent); err != nil {
		t.Fatal(err)
	}
	if sent.Version != 5 || sent.Tool != "Bash" || string(sent.Arguments) != string(args) || sent.OperatorPolicy != nil {
		t.Fatalf("closed review input: %+v", sent)
	}
	if string(dec.ModelInput) != fake.request.Messages[0].Content[0].Text {
		t.Fatal("the audit input is not what the model received")
	}
	s.m.interceptor.Log(ctx, 0, dec, "Bash", args, "denied")
	rows, err := pg.ListTaskIntercepts("closed-judge-probe", db.PendingInterceptListCap)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	detail, err := pg.GetInterceptDetail(rows[0].ID)
	if err != nil || detail == nil || detail.Audit == nil {
		t.Fatalf("detail=%+v err=%v", detail, err)
	}
	if detail.Audit.InitialReason != dec.Message || !reflect.DeepEqual(detail.Audit.JudgeAnswers, dec.JudgeAnswers) {
		t.Fatalf("stored audit lost the answers: %+v", detail.Audit)
	}
	if detail.Audit.JudgeAnswers[1].ID != "availability" || detail.Audit.JudgeAnswers[1].Answer != "yes" {
		t.Fatalf("answers changed in transit: %+v", detail.Audit.JudgeAnswers)
	}
}

// A customized judge prompt travels as operator_policy data in the closed
// input; the system prompt stays the fixed one.
func TestClosedJudgeWiringCarriesCustomPromptAsPolicy(t *testing.T) {
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)
	restoreJudgeSettings(t, pg)
	profileID := insertJudgeProfile(t, pg, "closed-judge-policy-probe", "openai-responses", "http://127.0.0.1:9")
	fake := &closedCaptureProvider{reply: closedDenyReply}
	s := &Server{
		m:             &Manager{pg: pg, interceptor: intercept.New(pg)},
		provByProfile: map[int64]*provEntry{profileID: {prov: fake}},
	}
	s.wireInterceptReviewer()
	if err := s.m.interceptor.SetJudgeConfig(intercept.JudgeConfig{
		Enabled: true, Mode: intercept.JudgeModeClosed, ProfileID: profileID, Prompt: "# 本项目补充判据\n- CORS 一律拒绝\n",
	}); err != nil {
		t.Fatal(err)
	}
	dec, ok := s.m.interceptor.Judge(t.Context(), "Bash", json.RawMessage(`{"command":"systemctl stop nginx"}`))
	if !ok {
		t.Fatal("judge off")
	}
	if len(fake.request.System) == 0 {
		t.Fatalf("the judge never reached the provider: %s", dec.Message)
	}
	if strings.Contains(fake.request.System[0], "CORS") {
		t.Fatal("the custom policy leaked into the system prompt")
	}
	var sent intercept.ReviewInput
	if err := json.Unmarshal([]byte(fake.request.Messages[0].Content[0].Text), &sent); err != nil {
		t.Fatal(err)
	}
	if sent.OperatorPolicy == nil || sent.OperatorPolicy.Text != "# 本项目补充判据\n- CORS 一律拒绝" || sent.OperatorPolicy.Truncated {
		t.Fatalf("policy not carried: %+v", sent.OperatorPolicy)
	}
}

// The hosted Jev service is a closed-vocabulary judge with its own protocol: in
// closed mode the wiring declines (not a failure), the call takes the freeform
// path, and Jev answers exactly as before.
func TestClosedJudgeWiringLeavesJevOnItsOwnProtocol(t *testing.T) {
	requests := make(chan []byte, 4)
	jevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests <- body
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"answers":{"decision":{"type":"choice","choice":"allow","confidence":1,"probabilities":{"allow":1,"ask":0,"deny":0}}}}`))
	}))
	defer jevSrv.Close()
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)
	restoreJudgeSettings(t, pg)
	profileID := insertJudgeProfile(t, pg, "closed-judge-jev-probe", "jev", jevSrv.URL)
	s := &Server{m: &Manager{pg: pg, interceptor: intercept.New(pg)}}
	s.wireInterceptReviewer()
	if err := s.m.interceptor.SetJudgeConfig(intercept.JudgeConfig{
		Enabled: true, Mode: intercept.JudgeModeClosed, ProfileID: profileID, FailAction: "deny",
	}); err != nil {
		t.Fatal(err)
	}
	// 经 Judge 入口：探针取裁决范围内的命令（动了本机服务），`pwd` 这种范围外的命令在见到判官之前就免裁决放行。
	dec, ok := s.m.interceptor.Judge(t.Context(), "Bash", json.RawMessage(`{"command":"systemctl stop nginx"}`))
	if !ok || dec.Action != "allow" || dec.ModelFallback || len(dec.JudgeAnswers) != 0 || !strings.HasPrefix(dec.Message, "[模型] Jev / System One 判定：allow") {
		t.Fatalf("ok=%v decision=%+v", ok, dec)
	}
	select {
	case body := <-requests:
		var req struct {
			Questions map[string]jev.ChoiceQuestion `json:"questions"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatal(err)
		}
		question, ok := req.Questions["decision"]
		if !ok || len(req.Questions) != 1 || question.Type != "choice" || len(question.Criteria) != 3 {
			t.Fatalf("Jev request changed: %s", body)
		}
		if strings.Contains(question.Instructions, "补充审批策略") {
			t.Fatalf("the closed mode leaked into the Jev policy: %q", question.Instructions)
		}
	default:
		t.Fatal("Jev was not called")
	}
	select {
	case body := <-requests:
		t.Fatalf("Jev was asked twice: %s", body)
	default:
	}
}

// judgeConfigSQLite is a Server over an in-memory settings table, for the
// judge configuration HTTP handlers. It shares the process-wide now() registration.
func judgeConfigSQLite(t *testing.T) *Server {
	t.Helper()
	judgeConfigSQLiteNow.Do(func() {
		sqlite.MustRegisterDeterministicScalarFunction("now", 0, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) {
			return "2026-01-01 00:00:00", nil
		})
	})
	sqldb, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })
	if _, err := sqldb.Exec(`CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, updated_at TEXT)`); err != nil {
		t.Fatal(err)
	}
	return &Server{m: &Manager{pg: &db.DB{DB: sqldb}, interceptor: intercept.New(&db.DB{DB: sqldb})}}
}

func putJudgeConfig(t *testing.T, s *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	s.interceptSetJudgeConfig(w, httptest.NewRequest("PUT", "/api/intercept/judge", strings.NewReader(body)))
	return w
}

func getJudgeConfig(t *testing.T, s *Server) map[string]json.RawMessage {
	t.Helper()
	w := httptest.NewRecorder()
	s.interceptGetJudgeConfig(w, httptest.NewRequest("GET", "/api/intercept/judge", nil))
	var got map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	return got
}

// mode is part of the judge configuration API: absent means freeform (the
// judge as it was before closed mode existed), anything but closed and
// freeform is rejected before anything is written, and the built-in template
// does not count as a customized prompt.
func TestJudgeConfigModeAPI(t *testing.T) {
	s := judgeConfigSQLite(t)
	if got := getJudgeConfig(t, s); string(got["mode"]) != `"freeform"` || string(got["prompt_customized"]) != "false" {
		t.Fatalf("defaults: mode=%s prompt_customized=%s", got["mode"], got["prompt_customized"])
	}
	if err := s.m.interceptor.SetJudgeConfig(intercept.JudgeConfig{Enabled: true, Mode: intercept.JudgeModeFreeform, FailAction: "deny"}); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"mode":"strict"}`, `{"mode":"Closed"}`, `{"mode":"policy"}`,
		`{"mode":"strict","enabled":false,"fail_action":"allow"}`,
	} {
		if w := putJudgeConfig(t, s, body); w.Code != 400 {
			t.Fatalf("body=%s status=%d body=%s", body, w.Code, w.Body.String())
		}
	}
	// A rejected mode writes nothing.
	if cfg := s.m.interceptor.GetJudgeConfig(); cfg.Mode != intercept.JudgeModeFreeform || !cfg.Enabled || cfg.FailAction != "deny" {
		t.Fatalf("a rejected mode changed the configuration: %+v", cfg)
	}
	if w := putJudgeConfig(t, s, `{"mode":"closed","fail_action":"ask","ask_timeout_action":"deny"}`); w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if cfg := s.m.interceptor.GetJudgeConfig(); cfg.Mode != intercept.JudgeModeClosed || cfg.Enabled {
		t.Fatalf("stored: %+v", cfg)
	}
	if w := putJudgeConfig(t, s, `{"mode":"freeform","fail_action":"ask","ask_timeout_action":"deny"}`); w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if got := getJudgeConfig(t, s); string(got["mode"]) != `"freeform"` {
		t.Fatalf("mode=%s", got["mode"])
	}
	// An absent or an empty mode stores the default, freeform, whichever mode was stored before.
	for _, body := range []string{`{"fail_action":"ask","ask_timeout_action":"deny"}`, `{"mode":"","fail_action":"ask","ask_timeout_action":"deny"}`} {
		if w := putJudgeConfig(t, s, `{"mode":"closed","fail_action":"ask","ask_timeout_action":"deny"}`); w.Code != 200 {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		if w := putJudgeConfig(t, s, body); w.Code != 200 {
			t.Fatalf("body=%s status=%d body=%s", body, w.Code, w.Body.String())
		}
		if cfg := s.m.interceptor.GetJudgeConfig(); cfg.Mode != intercept.JudgeModeFreeform {
			t.Fatalf("body=%s is not stored as the default freeform: %+v", body, cfg)
		}
	}
	if got := getJudgeConfig(t, s); string(got["prompt_customized"]) != "false" {
		t.Fatalf("the built-in template counts as customized: %s", got["prompt_customized"])
	}
	if w := putJudgeConfig(t, s, `{"mode":"closed","fail_action":"ask","ask_timeout_action":"deny","prompt":"# 本项目补充判据"}`); w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if got := getJudgeConfig(t, s); string(got["prompt_customized"]) != "true" || string(got["prompt"]) != `"# 本项目补充判据"` {
		t.Fatalf("a customization is not reported: prompt=%s prompt_customized=%s", got["prompt"], got["prompt_customized"])
	}
}
