package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

// toolguardKeys 是 K6 的六个设置键。
var toolguardKeys = []string{
	settingToolguardEnabled, settingToolMemoryLimitMB, settingToolTimeoutSeconds,
	settingToolWatchdogPollMS, settingToolWatchdogGraceMS, settingToolBGMaxLifeSec,
}

// preserveToolguardSettings 备份并还原这六个键（用例写的是隔离库，但要还原干净）。
func preserveToolguardSettings(t *testing.T, m *Manager) {
	t.Helper()
	type saved struct {
		value   string
		existed bool
	}
	old := map[string]saved{}
	for _, key := range toolguardKeys {
		v, ok, err := m.pg.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		old[key] = saved{value: v, existed: ok}
	}
	t.Cleanup(func() {
		for _, key := range toolguardKeys {
			if old[key].existed {
				_ = m.pg.SetSetting(key, old[key].value)
				continue
			}
			if _, err := m.pg.Exec("DELETE FROM settings WHERE key=$1", key); err != nil {
				t.Error(err)
			}
		}
		// 用例可能把 SDK 的钩子换掉，还原成「不接线」。
		agent.InstallResourceGuard(nil)
	})
}

// toolguardServer 起一个带认证的 Server，返回 PUT/GET 两个请求函数。
func toolguardServer(t *testing.T, m *Manager) func(method, body string) *httptest.ResponseRecorder {
	t.Helper()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	clampRestoreBoundary(t, m)
	s := New(ctx, m, dir, dir, dir)
	t.Cleanup(func() {
		cancel()
		s.Close()
	})
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/settings", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		return w
	}
}

// U6: the six keys validate as a group — one bad value rejects the whole PUT and
// NOTHING is persisted (no half-applied settings).
func TestToolguardSettingsRejectWholeBatch(t *testing.T) {
	m := proxyTestManager(t)
	preserveToolguardSettings(t, m)
	request := toolguardServer(t, m)

	// Start from a known-good, enabled configuration.
	if w := request(http.MethodPut, `{"toolguard_enabled":true,"tool_memory_limit_mb":1024,"tool_timeout_seconds":90}`); w.Code != http.StatusOK {
		t.Fatalf("valid PUT: %d %s", w.Code, w.Body.String())
	}
	before := toolguardPayload(m.pg)

	cases := []struct {
		name string
		body string
	}{
		{"memory over max", `{"toolguard_enabled":false,"tool_memory_limit_mb":65537}`},
		{"memory negative", `{"tool_memory_limit_mb":-1}`},
		{"timeout zero", `{"tool_timeout_seconds":0}`},
		{"timeout over max", `{"tool_timeout_seconds":601}`},
		{"poll too small", `{"tool_watchdog_poll_ms":10}`},
		{"poll too big", `{"tool_watchdog_poll_ms":60000}`},
		{"grace negative", `{"tool_watchdog_grace_ms":-5}`},
		{"grace too big", `{"tool_watchdog_grace_ms":60001}`},
		{"bg lifetime too big", `{"tool_bg_max_lifetime_seconds":86401}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if w := request(http.MethodPut, c.body); w.Code != http.StatusBadRequest {
				t.Fatalf("invalid value accepted: %d %s", w.Code, w.Body.String())
			}
			// 整份不落库：包括同一份里那个合法的 toolguard_enabled。
			if after := toolguardPayload(m.pg); !equalPayload(before, after) {
				t.Fatalf("rejected PUT changed settings:\nbefore=%v\nafter=%v", before, after)
			}
		})
	}
}

// A valid PUT persists all six and echoes them back.
func TestToolguardSettingsPersist(t *testing.T) {
	m := proxyTestManager(t)
	preserveToolguardSettings(t, m)
	request := toolguardServer(t, m)

	body := `{"toolguard_enabled":true,"tool_memory_limit_mb":512,"tool_timeout_seconds":45,
	          "tool_watchdog_poll_ms":100,"tool_watchdog_grace_ms":500,"tool_bg_max_lifetime_seconds":3600}`
	if w := request(http.MethodPut, body); w.Code != http.StatusOK {
		t.Fatalf("PUT: %d %s", w.Code, w.Body.String())
	}
	w := request(http.MethodGet, "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET: %d", w.Code)
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		settingToolguardEnabled:    "true",
		settingToolMemoryLimitMB:   "512",
		settingToolTimeoutSeconds:  "45",
		settingToolWatchdogPollMS:  "100",
		settingToolWatchdogGraceMS: "500",
		settingToolBGMaxLifeSec:    "3600",
	}
	for key, expect := range want {
		raw, ok := payload[key]
		if !ok {
			t.Fatalf("%s missing from GET payload", key)
		}
		if got := strings.TrimSpace(string(raw)); got != expect {
			t.Fatalf("%s = %s, want %s", key, got, expect)
		}
	}
}

// The clamp: guard off → zero Limits (whole chain no-op); guard on → values land on
// the SDK struct with sane units; out-of-range stored values fall back to defaults.
func TestToolguardLimitsClamp(t *testing.T) {
	m := proxyTestManager(t)
	preserveToolguardSettings(t, m)

	if err := m.pg.SetSettingsAtomic(context.Background(), map[string]string{
		settingToolguardEnabled:    "false",
		settingToolMemoryLimitMB:   "4096",
		settingToolWatchdogPollMS:  "100",
		settingToolWatchdogGraceMS: "500",
		settingToolBGMaxLifeSec:    "600",
	}); err != nil {
		t.Fatal(err)
	}
	if lim := toolguardLimits(m.pg); lim != (actool.Limits{}) {
		t.Fatalf("guard off must yield zero Limits, got %+v", lim)
	}

	if err := m.pg.SetSettingsAtomic(context.Background(), map[string]string{
		settingToolguardEnabled:    "true",
		settingToolMemoryLimitMB:   "4096",
		settingToolTimeoutSeconds:  "90",
		settingToolWatchdogPollMS:  "100",
		settingToolWatchdogGraceMS: "500",
		settingToolBGMaxLifeSec:    "600",
	}); err != nil {
		t.Fatal(err)
	}
	lim := toolguardLimits(m.pg)
	if lim.MemoryLimitBytes != 4096<<20 {
		t.Fatalf("memory limit = %d", lim.MemoryLimitBytes)
	}
	if lim.PollInterval != 100*time.Millisecond || lim.Grace != 500*time.Millisecond {
		t.Fatalf("poll/grace = %v/%v", lim.PollInterval, lim.Grace)
	}
	if lim.MaxLifetime != 600*time.Second || lim.ForegroundTimeout != 90*time.Second {
		t.Fatalf("lifetime/foreground = %v/%v", lim.MaxLifetime, lim.ForegroundTimeout)
	}

	// memory 0 = 不启看门狗（不是「0 字节上限」）。
	if err := m.pg.SetSetting(settingToolMemoryLimitMB, "0"); err != nil {
		t.Fatal(err)
	}
	if lim := toolguardLimits(m.pg); lim.MemoryLimitBytes != 0 {
		t.Fatalf("memory 0 should disable the watchdog, got %d", lim.MemoryLimitBytes)
	}
	// bg 墙钟 0 = 不设（Monitor 常驻不被杀）。
	if err := m.pg.SetSetting(settingToolBGMaxLifeSec, "0"); err != nil {
		t.Fatal(err)
	}
	if lim := toolguardLimits(m.pg); lim.MaxLifetime != 0 {
		t.Fatalf("bg lifetime 0 should disable the wall clock, got %v", lim.MaxLifetime)
	}
	// 垃圾值（库里被手改）回落默认，不 panic、不产生 0 上限。
	if err := m.pg.SetSetting(settingToolMemoryLimitMB, "not-a-number"); err != nil {
		t.Fatal(err)
	}
	if lim := toolguardLimits(m.pg); lim.MemoryLimitBytes != defaultToolMemoryLimitMB<<20 {
		t.Fatalf("garbage memory setting should fall back to default, got %d", lim.MemoryLimitBytes)
	}
}

// wireTools must install the limits source into the SDK so the guard actually sees
// what the settings say (现读：改完设置不用重启).
func TestToolguardWiredIntoSDK(t *testing.T) {
	m := proxyTestManager(t)
	preserveToolguardSettings(t, m)
	if err := m.pg.SetSettingsAtomic(context.Background(), map[string]string{
		settingToolguardEnabled:  "true",
		settingToolMemoryLimitMB: "777",
	}); err != nil {
		t.Fatal(err)
	}
	wireTools(m.pg, nil)
	if got := actool.CurrentLimits().MemoryLimitBytes; got != 777<<20 {
		t.Fatalf("SDK did not see the wired limits: %d", got)
	}
	// 现读：改设置立即生效，不重建 agent。
	if err := m.pg.SetSetting(settingToolMemoryLimitMB, "888"); err != nil {
		t.Fatal(err)
	}
	if got := actool.CurrentLimits().MemoryLimitBytes; got != 888<<20 {
		t.Fatalf("limits are not read per spawn: %d", got)
	}
}

// execPython runs the script in its own process group and enforces the memory
// limit (K6 §6.4): the overrun is reported to the model, not silently truncated
// to "[超时终止]". The report may arrive as the output body or as the returned
// error — execPython puts the memory-killed note in the error and the caller
// (runCustomTool) prepends it to what the model sees, so both channels satisfy
// the contract. Windows has no process-tree memory sampler (proc_other.go
// stubs), so there the limit is only enforced via cgroup or a future sampler;
// this test pins the Linux watchdog path.
func TestExecPythonHonorsMemoryLimit(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	if runtime.GOOS == "windows" {
		t.Skip("no process-tree memory sampler on windows (internal/toolguard/proc_other.go stubs); the limit is enforced on Linux via the sampled watchdog or cgroup v2")
	}
	agent.InstallResourceGuard(func() actool.Limits {
		return actool.Limits{MemoryLimitBytes: 64 << 20, PollInterval: 100 * time.Millisecond, Grace: 200 * time.Millisecond}
	})
	t.Cleanup(func() { agent.InstallResourceGuard(nil) })

	code := "b = bytearray(512 << 20)\nfor i in range(0, len(b), 4096): b[i] = 1\nimport time; time.sleep(30)\n"
	out, err := execPython(context.Background(), python, "test-oom", code, map[string]any{}, t.TempDir(), nil, 30*time.Second)
	report := out + "\n" + fmt.Sprint(err)
	if !strings.Contains(report, "memory limit exceeded") {
		t.Fatalf("expected a memory-limit report in output or error, got out=%q err=%v", out, err)
	}
	if !strings.Contains(report, "limit 64 MiB") {
		t.Fatalf("report should carry the limit value: out=%q err=%v", out, err)
	}
}

func equalPayload(a, b map[string]any) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ab) == string(bb)
}
