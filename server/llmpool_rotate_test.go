package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

// These tests flip global settings and read the global failover chain, so none of
// them calls t.Parallel: Go only runs the parallel tests of a package once every
// sequential test has returned, which keeps the switches ours for the duration.

// setLLMPoolSettings sets the three failover switches and returns a func that puts
// back whatever was there — the test database is shared.
func setLLMPoolSettings(t *testing.T, pg *db.DB, poolOn, bindFallback, rotate bool) func() {
	t.Helper()
	keys := []string{settingLLMPoolOn, settingLLMPoolBindFallback, settingLLMPoolRotate}
	before := map[string]string{}
	for _, key := range keys {
		v, ok, err := pg.GetSetting(key)
		if err != nil {
			t.Fatalf("read %s: %v", key, err)
		}
		if ok {
			before[key] = v
		}
	}
	set := func() {
		if err := pg.SetBool(settingLLMPoolOn, poolOn); err != nil {
			t.Errorf("set %s: %v", settingLLMPoolOn, err)
		}
		if err := pg.SetBool(settingLLMPoolBindFallback, bindFallback); err != nil {
			t.Errorf("set %s: %v", settingLLMPoolBindFallback, err)
		}
		if err := pg.SetBool(settingLLMPoolRotate, rotate); err != nil {
			t.Errorf("set %s: %v", settingLLMPoolRotate, err)
		}
	}
	set()
	return func() {
		for _, key := range keys {
			v, ok := before[key]
			switch {
			case ok:
				_ = pg.SetSetting(key, v)
			default:
				_, _ = pg.Exec("DELETE FROM settings WHERE key=$1", key)
			}
		}
	}
}

// poolRotateFixture is a Server whose failover chain holds three scripted
// providers — head, a, b — with the failover switches as asked. Profiles other
// tests left in the shared database may also sit in the chain; they get scripted
// providers too, so nothing here ever reaches the network, and the assertions
// count leads per provider instead of trusting the chain's exact length.
type poolRotateFixture struct {
	s    *Server
	m    *Manager
	ids  []int64
	prov []*scriptedLLMProvider // head, a, b — in the order of ids
}

func newPoolRotateFixture(t *testing.T, poolOn, bindFallback, rotate bool) *poolRotateFixture {
	t.Helper()
	m := newTestManager(t, t.TempDir())
	restore := setLLMPoolSettings(t, m.pg, poolOn, bindFallback, rotate)
	s := &Server{m: m, provByProfile: map[int64]*provEntry{}, llmHealth: llmpool.NewRegistry(nil, nil)}
	f := &poolRotateFixture{s: s, m: m}
	t.Cleanup(func() {
		restore()
		for _, id := range f.ids {
			_ = m.pg.DeleteProfile(id)
		}
	})
	stamp := time.Now().UnixNano()
	for i, name := range []string{"head", "a", "b"} {
		p := &db.LLMProfile{
			Name: fmt.Sprintf("rotate-%s-%d", name, stamp), Format: "openai",
			Model: "m-" + name, APIKey: "k-" + name,
		}
		id, err := m.pg.SaveProfile(p)
		if err != nil {
			t.Fatal(err)
		}
		f.ids = append(f.ids, id)
		f.prov = append(f.prov, &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: name}}})
		s.provByProfile[id] = &provEntry{prov: f.prov[i], cfg: agent.Config{Model: "m-" + name}}
	}
	profiles, err := m.pg.PoolProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range profiles {
		if _, mine := s.provByProfile[p.ID]; mine {
			continue
		}
		s.provByProfile[p.ID] = &provEntry{
			prov: &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "extra"}}},
			cfg:  agent.Config{Model: "extra"},
		}
	}
	return f
}

// leads drains n requests through prov and returns the text each one answered
// with, in order.
func leads(t *testing.T, prov llm.Provider, n int) []string {
	t.Helper()
	out := make([]string, 0, n)
	for range n {
		events, err := collectTaskLLMStream(prov.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil {
			t.Fatalf("request %d failed: %v", len(out), err)
		}
		if len(events) != 1 {
			t.Fatalf("request %d: events=%+v, want one text delta", len(out), events)
		}
		out = append(out, events[0].Text)
	}
	return out
}

func assertLeads(t *testing.T, prov []*scriptedLLMProvider, want ...int) {
	t.Helper()
	for i, w := range want {
		if prov[i].calls != w {
			t.Fatalf("leads head=%d a=%d b=%d, want %v", prov[0].calls, prov[1].calls, prov[2].calls, want)
		}
	}
}

// assertScripted checks that every member of the pool is a scripted provider. The
// chain is whatever other tests left in the shared database; the lead counts mean
// nothing — and a request could even leave for the network — if any member is real.
func assertScripted(t *testing.T, pool llm.Provider) {
	t.Helper()
	members, ok := pool.(interface{ Members() []*llmpool.Member })
	if !ok {
		t.Fatalf("got %T, want a failover pool", pool)
	}
	for _, m := range members.Members() {
		if _, ok := m.Prov.(*scriptedLLMProvider); !ok {
			t.Fatalf("pool member %q (%s) is a %T, want a scripted provider", m.Name, m.Model, m.Prov)
		}
	}
}

func TestLLMPoolRotateSettingRoundTrip(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	_, _ = m.pg.Exec("DELETE FROM settings WHERE key=$1", settingLLMPoolRotate)
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM settings WHERE key=$1", settingLLMPoolRotate) })
	if m.LLMPoolRotate() {
		t.Fatal("rotate must default off")
	}
	if err := m.SetLLMPoolRotate(true); err != nil {
		t.Fatal(err)
	}
	if !m.LLMPoolRotate() {
		t.Fatal("rotate did not persist")
	}
	if err := m.SetLLMPoolRotate(false); err != nil {
		t.Fatal(err)
	}
	if m.LLMPoolRotate() {
		t.Fatal("rotate did not turn back off")
	}
}

// The rotate switch only means something while failover itself is on.
func TestLLMPoolRotateIsInertWhilePoolOff(t *testing.T) {
	f := newPoolRotateFixture(t, false, false, true)
	if f.s.llmRotateOn() {
		t.Fatal("rotate must not apply while the failover switch is off")
	}
	bare := &scriptedLLMProvider{}
	if got := f.s.poolForActive(f.ids[0], bare, agent.Config{}); got != llm.Provider(bare) {
		t.Fatalf("pool off: got %T, want the bare provider back", got)
	}
}

func TestPoolForActiveRotatesTheLeadWhenEnabled(t *testing.T) {
	f := newPoolRotateFixture(t, true, false, true)
	pool := f.s.poolForActive(f.ids[0], f.prov[0], agent.Config{})
	assertScripted(t, pool)
	if _, ok := pool.(*llmpool.Pool); !ok {
		t.Fatalf("got %T, want a failover pool", pool)
	}
	// Every member leads exactly once per pass over the chain, whatever else other
	// tests left in it.
	n := 2 * len(pool.(*llmpool.Pool).Members())
	leads(t, pool, n)
	assertLeads(t, f.prov, 2, 2, 2)
}

func TestPoolForActiveKeepsTheHeadFirstWhenRotateOff(t *testing.T) {
	f := newPoolRotateFixture(t, true, false, false)
	pool := f.s.poolForActive(f.ids[0], f.prov[0], agent.Config{})
	assertScripted(t, pool)
	leads(t, pool, 9)
	assertLeads(t, f.prov, 9, 0, 0)
}

// A bound profile is a deliberate choice of model: with bound-profile fallback on
// it still leads every request even while rotate-all is on — the rest of the
// chain stays what it was, a fallback.
func TestPoolForBindingKeepsTheBoundProfileLeading(t *testing.T) {
	f := newPoolRotateFixture(t, true, true, true)
	pool := f.s.poolForBinding(f.ids[1], f.prov[1], agent.Config{})
	assertScripted(t, pool)
	if _, ok := pool.(*llmpool.Pool); !ok {
		t.Fatalf("got %T, want a failover pool around the bound profile", pool)
	}
	leads(t, pool, 9)
	assertLeads(t, f.prov, 0, 9, 0)
}

func TestLLMPoolStatusReportsRotate(t *testing.T) {
	f := newPoolRotateFixture(t, true, false, false)
	if f.s.llmPoolStatus()["rotate"] != false {
		t.Fatal("status must report rotate off by default")
	}
	if err := f.m.SetLLMPoolRotate(true); err != nil {
		t.Fatal(err)
	}
	if f.s.llmPoolStatus()["rotate"] != true {
		t.Fatal("status must report rotate on")
	}
}

// PUT /api/settings carries the switch, answers with the saved value, and drops
// the pools cached under the old setting so bound-profile chains are rebuilt.
func TestPutSettingsLLMPoolRotate(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clampRestoreBoundary(t, m)
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	if _, err := m.pg.Exec("DELETE FROM settings WHERE key=$1", settingLLMPoolRotate); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM settings WHERE key=$1", settingLLMPoolRotate) })

	// 让「需要重建」可观察：配上一份环境 LLM 并标成已开启。PUT 之后全局 provider
	// 应被重建（llmDirect 从 nil 变回非 nil）。
	s.cfgMu.Lock()
	s.llmCfg = agent.Config{Format: "openai", Model: "m-rotate", APIKey: "k-rotate"}
	s.llmOn = true
	s.llmDirect = nil
	s.cfgMu.Unlock()
	t.Cleanup(func() {
		s.cfgMu.Lock()
		s.llmOn, s.llmDirect = false, nil
		s.cfgMu.Unlock()
	})

	get := func() bool {
		res := httptest.NewRecorder()
		s.getSettings(res, httptest.NewRequest(http.MethodGet, "/api/settings", nil))
		var payload map[string]any
		if err := json.Unmarshal(res.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		on, ok := payload["llm_pool_rotate"].(bool)
		if !ok {
			t.Fatalf("GET /api/settings has no boolean llm_pool_rotate: %#v", payload["llm_pool_rotate"])
		}
		return on
	}
	put := func(body string) int {
		res := httptest.NewRecorder()
		s.putSettings(res, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)))
		return res.Code
	}

	if get() {
		t.Fatal("rotate must default off")
	}
	s.poolCacheMu.Lock()
	s.poolCache = map[int64]*llmpool.Pool{99: {}}
	s.poolCacheMu.Unlock()

	if code := put(`{"llm_pool_rotate":true}`); code != http.StatusOK {
		t.Fatalf("PUT status=%d", code)
	}
	if !get() || !m.LLMPoolRotate() {
		t.Fatal("PUT did not save rotate on")
	}
	s.poolCacheMu.Lock()
	_, cached := s.poolCache[99]
	s.poolCacheMu.Unlock()
	if cached {
		t.Fatal("pools built under the old switch were kept")
	}
	s.cfgMu.Lock()
	rebuilt := s.llmDirect != nil
	s.cfgMu.Unlock()
	if !rebuilt {
		t.Fatal("PUT llm_pool_rotate did not rebuild the global provider chain")
	}

	// Leaving the field out must not touch the stored value.
	s.poolCacheMu.Lock()
	s.poolCache = map[int64]*llmpool.Pool{}
	s.poolCacheMu.Unlock()
	if code := put(`{}`); code != http.StatusOK {
		t.Fatalf("PUT status=%d", code)
	}
	if !get() {
		t.Fatal("a PUT without llm_pool_rotate changed it")
	}
	if code := put(`{"llm_pool_rotate":false}`); code != http.StatusOK {
		t.Fatalf("PUT status=%d", code)
	}
	if get() {
		t.Fatal("PUT did not turn rotate back off")
	}
}
