package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestLLMProfileProxyMasksUserinfo(t *testing.T) {
	tests := []struct {
		name  string
		proxy string
		want  string
	}{
		{name: "credentials", proxy: "socks5://user:secret@10.0.0.8:1080", want: "socks5://***@10.0.0.8:1080"},
		{name: "without credentials", proxy: "http://127.0.0.1:8080", want: "http://127.0.0.1:8080"},
		{name: "empty", proxy: "", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := llmProfileDTO(&db.LLMProfile{Proxy: tt.proxy}).Proxy
			if got != tt.want {
				t.Fatalf("proxy = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestResolveProfileProxyInput(t *testing.T) {
	const (
		realProxy   = "socks5://user:secret@10.0.0.8:1080"
		maskedProxy = "socks5://***@10.0.0.8:1080"
	)
	profileID := int64(42)
	lookup := func(id int64) (*db.LLMProfile, error) {
		if id != profileID {
			t.Fatalf("lookup id = %d", id)
		}
		return &db.LLMProfile{ID: profileID, Proxy: realProxy}, nil
	}
	tests := []struct {
		name      string
		raw       string
		profileID *int64
		want      string
	}{
		{name: "explicit new value", raw: "http://proxy.example:8080", profileID: &profileID, want: "http://proxy.example:8080"},
		{name: "masked value", raw: maskedProxy, profileID: &profileID, want: realProxy},
		{name: "empty existing profile", raw: "", profileID: &profileID, want: realProxy},
		{name: "empty new value", raw: "", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveProfileProxyInput(tt.raw, tt.profileID, lookup)
			if err != nil || got != tt.want {
				t.Fatalf("proxy = %q, err = %v, want %q", got, err, tt.want)
			}
		})
	}

	// A placeholder that restores nothing is ambiguous: it must be refused, not
	// silently turned into a direct connection or into the stored value.
	rejected := []struct {
		name      string
		raw       string
		profileID *int64
	}{
		{name: "masked value without profile", raw: maskedProxy},
		{name: "masked value edited elsewhere", raw: "socks5://***@10.0.0.9:1080", profileID: &profileID},
	}
	for _, tt := range rejected {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveProfileProxyInput(tt.raw, tt.profileID, lookup)
			if err == nil || got != "" {
				t.Fatalf("proxy = %q, err = %v, want a rejection", got, err)
			}
		})
	}

	t.Run("lookup failure", func(t *testing.T) {
		wantErr := errors.New("synthetic lookup failure")
		_, err := resolveProfileProxyInput(maskedProxy, &profileID, func(int64) (*db.LLMProfile, error) {
			return nil, wantErr
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("error = %v, want %v", err, wantErr)
		}
	})

	t.Run("missing profile", func(t *testing.T) {
		_, err := resolveProfileProxyInput(maskedProxy, &profileID, func(int64) (*db.LLMProfile, error) {
			return nil, nil
		})
		if err == nil {
			t.Fatal("masked input for a missing profile must not silently become a direct connection")
		}
	})
}

func TestResolveProfileProxyWithoutDatabase(t *testing.T) {
	s := &Server{}
	proxy, err := s.resolveProfileProxy("", nil)
	if err != nil || proxy != "" {
		t.Fatalf("empty direct proxy = %q, err = %v", proxy, err)
	}
	proxy, err = s.resolveProfileProxy("http://proxy.example:8080", nil)
	if err != nil || proxy != "http://proxy.example:8080" {
		t.Fatalf("explicit direct proxy = %q, err = %v", proxy, err)
	}
}

func TestLLMProfileProxyMaskedRoundTrip(t *testing.T) {
	const realProxy = "socks5://roundtrip:secret@127.0.0.1:18080"
	m := newTestManager(t, t.TempDir())
	if m.pg == nil {
		t.Fatal("postgres unavailable (nil pool)")
	}
	name := fmt.Sprintf("proxy-roundtrip-%d", time.Now().UnixNano())
	profileID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: name, Format: "openai", Model: "synthetic", APIKey: "synthetic-key", Proxy: realProxy,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`UPDATE tasks SET llm_profile_id=NULL WHERE llm_profile_id=$1`, profileID)
		_, _ = m.pg.Exec(`UPDATE agents SET llm_profile_id=NULL WHERE llm_profile_id=$1`, profileID)
		_, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profileID)
	})

	dir := t.TempDir()
	clampRestoreBoundary(t, m)
	s := New(t.Context(), m, dir, dir, dir)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) *httptest.ResponseRecorder {
		var raw bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&raw).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, &raw)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.pgListProfiles(rec, req)
		if method == http.MethodPost {
			rec = httptest.NewRecorder()
			s.pgSaveProfile(rec, req)
		}
		return rec
	}

	list := do(http.MethodGet, "/api/llm/profiles", nil)
	if list.Code != http.StatusOK || strings.Contains(list.Body.String(), "roundtrip:secret") || !strings.Contains(list.Body.String(), "socks5://***@127.0.0.1:18080") {
		t.Fatalf("profile list leaked or did not mask proxy: code=%d", list.Code)
	}
	stored, err := m.pg.ProfileByID(profileID)
	if err != nil || stored == nil {
		t.Fatalf("stored profile: %v", err)
	}
	stored.Proxy = "socks5://***@127.0.0.1:18080"
	saved := do(http.MethodPost, "/api/llm/profiles", stored)
	if saved.Code != http.StatusOK {
		t.Fatalf("masked save code=%d body=%s", saved.Code, saved.Body.String())
	}
	after, err := m.pg.ProfileByID(profileID)
	if err != nil || after.Proxy != realProxy {
		t.Fatalf("masked save changed stored proxy: proxy=%q err=%v", after.Proxy, err)
	}

	after.Proxy = ""
	cleared := do(http.MethodPost, "/api/llm/profiles", after)
	if cleared.Code != http.StatusOK {
		t.Fatalf("clear save code=%d body=%s", cleared.Code, cleared.Body.String())
	}
	after, err = m.pg.ProfileByID(profileID)
	if err != nil || after.Proxy != "" {
		t.Fatalf("explicit clear did not clear proxy: proxy=%q err=%v", after.Proxy, err)
	}
}

func TestLegacyLLMConfigMasksProxy(t *testing.T) {
	s := &Server{
		llmOn:  true,
		llmCfg: agent.ConfigFrom("openai", "m", "https://example.test/v1", "synthetic-key", "socks5://user:secret@10.0.0.8:1080"),
	}
	rec := httptest.NewRecorder()
	s.getLLM(rec, httptest.NewRequest(http.MethodGet, "/api/llm", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || strings.Contains(body, "user:secret") || !strings.Contains(body, "socks5://***@10.0.0.8:1080") {
		t.Fatalf("legacy config leaked or did not mask proxy: code=%d body=%s", rec.Code, body)
	}
}

func TestLegacyLLMConfigProxyMaskedRoundTrip(t *testing.T) {
	const realProxy = "socks5://legacy:secret@127.0.0.1:18081"
	m := newTestManager(t, t.TempDir())
	if m.pg == nil {
		t.Fatal("postgres unavailable (nil pool)")
	}
	pg := m.pg
	// setLLM 固定写名为 default 的档案并把它设为激活；用例前后把这两样还原。
	prev, err := pg.ActiveProfile()
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := pg.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	var oldDefault *db.LLMProfile
	for _, p := range profiles {
		if p.Name == "default" {
			if oldDefault, err = pg.ProfileByID(p.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	var defaultID int64
	if oldDefault != nil {
		defaultID = oldDefault.ID
	}
	t.Cleanup(func() {
		if oldDefault == nil {
			if defaultID == 0 {
				// 用例在第一次读到 default 档案之前就失败时，按名字找回它，别把行留在共享隔离库里。
				if profiles, err := pg.ListProfiles(); err == nil {
					for _, p := range profiles {
						if p.Name == "default" {
							defaultID = p.ID
						}
					}
				}
			}
			_, _ = pg.Exec(`UPDATE tasks SET llm_profile_id=NULL WHERE llm_profile_id=$1`, defaultID)
			_, _ = pg.Exec(`UPDATE agents SET llm_profile_id=NULL WHERE llm_profile_id=$1`, defaultID)
		} else {
			_, _ = pg.SaveProfile(oldDefault)
		}
		if prev != nil {
			_ = pg.SetActiveProfile(prev.ID)
		} else {
			_, _ = pg.Exec(`UPDATE llm_profiles SET is_default=false WHERE is_default`)
		}
		if oldDefault == nil && defaultID != 0 {
			_, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, defaultID)
		}
	})

	dir := t.TempDir()
	clampRestoreBoundary(t, m)
	s := New(t.Context(), m, dir, dir, dir)
	s.cfgMu.Lock()
	s.llmCfg = agent.ConfigFrom("openai", "synthetic-legacy", "https://example.test/v1", "synthetic-key", realProxy)
	s.llmOn = true
	s.cfgMu.Unlock()

	post := func(payload map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		s.setLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm", bytes.NewReader(raw)))
		return rec
	}
	get := func() map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		s.getLLM(rec, httptest.NewRequest(http.MethodGet, "/api/llm", nil))
		var payload map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("getLLM code=%d body=%s", rec.Code, rec.Body.String())
		}
		return payload
	}
	storedProxy := func() string {
		t.Helper()
		profiles, err := pg.ListProfiles()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range profiles {
			if p.Name == "default" {
				defaultID = p.ID
				return p.Proxy
			}
		}
		t.Fatal("default profile missing")
		return ""
	}

	// A value typed in full still saves as before.
	if rec := post(map[string]any{
		"provider": "openai", "model": "synthetic-legacy", "base_url": "https://example.test/v1", "proxy": realProxy,
	}); rec.Code != http.StatusOK {
		t.Fatalf("explicit save code=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := storedProxy(); got != realProxy {
		t.Fatalf("explicit save stored proxy=%q", got)
	}

	// A client that posts back what getLLM echoed must not persist the placeholder.
	roundTrip := get()
	if masked, _ := roundTrip["proxy"].(string); masked != "socks5://***@127.0.0.1:18081" {
		t.Fatalf("getLLM proxy = %q, want the masked form", masked)
	}
	if rec := post(roundTrip); rec.Code != http.StatusOK {
		t.Fatalf("round-trip save code=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := storedProxy(); got != realProxy {
		t.Fatalf("round-trip save changed stored proxy: proxy=%q", got)
	}

	// The placeholder is still there but the host was edited: nothing to restore, so refuse.
	edited := get()
	edited["proxy"] = "socks5://***@127.0.0.1:18082"
	if rec := post(edited); rec.Code != http.StatusBadRequest {
		t.Fatalf("edited masked save code=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := storedProxy(); got != realProxy {
		t.Fatalf("edited masked save changed stored proxy: proxy=%q", got)
	}
}

func TestPGSaveProfileRejectsMaskedProxyWithoutStoredValue(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	if m.pg == nil {
		t.Fatal("postgres unavailable (nil pool)")
	}
	s := &Server{m: m}
	name := fmt.Sprintf("masked-new-%d", time.Now().UnixNano())
	// The assertion that matters is "nothing was saved"; if it ever fails, the row
	// it leaves behind must not stay in the shared database.
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE name=$1`, name) })
	body, err := json.Marshal(map[string]any{
		"name": name, "format": "openai", "model": "synthetic", "api_key": "synthetic-key",
		"proxy": "socks5://***@10.0.0.8:1080",
	})
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("masked proxy on a new profile: code=%d body=%s", rec.Code, rec.Body.String())
	}
	profiles, err := m.pg.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range profiles {
		if p.Name == name {
			t.Fatalf("the rejected profile was saved: %+v", p)
		}
	}
}
