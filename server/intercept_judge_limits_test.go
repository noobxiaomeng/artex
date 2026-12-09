package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dbtest"
)

// The judge configuration endpoint feeds two numbers straight into
// context.WithTimeout and the human-approval timer (intercept/judge_retry.go:71,
// intercept/intercept.go:667). Without bounds a value the operator mistypes —
// 0 seconds, or a week — is stored verbatim and applied to every later verdict.
// An out-of-range value must be rejected before anything is written.
func TestJudgeConfigRejectsOutOfRangeTimeoutsBeforeSaving(t *testing.T) {
	// No manager is needed: invalid input must be rejected before database writes.
	s := &Server{}
	for _, fields := range []string{
		`"timeout_seconds":-1`, `"timeout_seconds":601`,
		`"ask_timeout_seconds":-1`, `"ask_timeout_seconds":86401`,
	} {
		t.Run(fields, func(t *testing.T) {
			req := httptest.NewRequest("PUT", "/api/intercept/judge", strings.NewReader(`{"fail_action":"allow","ask_timeout_action":"deny",`+fields+`}`))
			w := httptest.NewRecorder()
			s.interceptSetJudgeConfig(w, req)
			if w.Code != 400 {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

// The bounds must not be so tight that the documented maximum is refused, and a
// stored value must survive a round trip unchanged.
func TestJudgeConfigAcceptsTimeoutBoundsAndRoundTrips(t *testing.T) {
	s := judgeConfigSQLite(t)
	for _, tc := range []struct{ timeout, ask int }{{1, 1}, {600, 86400}} {
		cfg := s.m.interceptor.GetJudgeConfig()
		cfg.TimeoutSeconds, cfg.AskTimeoutSeconds = tc.timeout, tc.ask
		body, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		s.interceptSetJudgeConfig(w, httptest.NewRequest("PUT", "/api/intercept/judge", strings.NewReader(string(body))))
		if w.Code != 200 {
			t.Fatalf("timeout=%d ask=%d status=%d body=%s", tc.timeout, tc.ask, w.Code, w.Body.String())
		}
		// A fresh interceptor proves persistence rather than cache reuse.
		s.m.interceptor = intercept.New(s.m.pg)
		if got := s.m.interceptor.GetJudgeConfig(); got.TimeoutSeconds != tc.timeout || got.AskTimeoutSeconds != tc.ask {
			t.Fatalf("saved timeout=%d ask=%d, got %+v", tc.timeout, tc.ask, got)
		}
	}
}

// profile_id selects the model that answers; a dangling id is accepted today and
// only surfaces at verdict time as "裁判模型 profile N 不可用", i.e. every tool
// call after the save asks for a human instead of being judged.
func TestJudgeConfigRejectsUnknownProfileBeforeSaving(t *testing.T) {
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)
	for _, key := range []string{"llm_judge_profile_id", "llm_judge_timeout_seconds", "llm_judge_ask_timeout_seconds"} {
		value, exists, err := pg.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if exists {
				_, err = pg.Exec(`UPDATE settings SET value=$2 WHERE key=$1`, key, value)
			} else {
				_, err = pg.Exec(`DELETE FROM settings WHERE key=$1`, key)
			}
			if err != nil {
				t.Errorf("restore %s: %v", key, err)
			}
		})
	}
	profileID, err := pg.SaveProfile(&db.LLMProfile{Name: "judge-profile-bounds", Format: "anthropic", Model: "claude-x", APIKey: "sk-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profileID); err != nil {
			t.Errorf("delete profile: %v", err)
		}
	})
	s := &Server{m: &Manager{pg: pg, interceptor: intercept.New(pg)}}
	put := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.interceptSetJudgeConfig(w, httptest.NewRequest("PUT", "/api/intercept/judge", strings.NewReader(body)))
		return w
	}
	if w := put(fmt.Sprintf(`{"fail_action":"allow","ask_timeout_action":"deny","profile_id":%d}`, profileID+999999)); w.Code != 400 {
		t.Fatalf("unknown profile accepted: status=%d body=%s", w.Code, w.Body.String())
	}
	if cfg := s.m.interceptor.GetJudgeConfig(); cfg.ProfileID != 0 {
		t.Fatalf("a rejected profile_id was persisted: %+v", cfg)
	}
	if w := put(fmt.Sprintf(`{"fail_action":"allow","ask_timeout_action":"deny","profile_id":%d}`, profileID)); w.Code != 200 {
		t.Fatalf("existing profile rejected: status=%d body=%s", w.Code, w.Body.String())
	}
	if cfg := s.m.interceptor.GetJudgeConfig(); cfg.ProfileID != profileID {
		t.Fatalf("profile_id=%d not stored: %+v", profileID, cfg)
	}
	// 0 keeps meaning "follow the active profile".
	if w := put(`{"fail_action":"allow","ask_timeout_action":"deny","profile_id":0}`); w.Code != 200 {
		t.Fatalf("profile_id 0 rejected: status=%d body=%s", w.Code, w.Body.String())
	}
}
