package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// 设置 evidence_verify（证据逐字回验档位）：未设置回显 warn；PUT 只收 off / warn / block，
// 其余 400 且不落库；wireTools 把档位读取器接到 agent 上，改完下一次读就是新值。
func TestEvidenceVerifySettingAndWiring(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	clampRestoreBoundary(t, m)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	if _, err := m.pg.Exec("DELETE FROM settings WHERE key=$1", settingEvidenceVerify); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM settings WHERE key=$1", settingEvidenceVerify) })

	get := func() string {
		res := httptest.NewRecorder()
		s.getSettings(res, httptest.NewRequest(http.MethodGet, "/api/settings", nil))
		var payload map[string]any
		if err := json.Unmarshal(res.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		v, ok := payload["evidence_verify"].(string)
		if !ok {
			t.Fatalf("GET /api/settings 没有字符串形式的 evidence_verify：%#v", payload["evidence_verify"])
		}
		return v
	}
	put := func(body string) int {
		res := httptest.NewRecorder()
		s.putSettings(res, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)))
		return res.Code
	}

	if got := get(); got != "warn" {
		t.Fatalf("未设置时应回显 warn，实际 %q", got)
	}
	for _, v := range []string{"block", "off", " BLOCK ", "warn"} {
		if code := put(`{"evidence_verify":"` + v + `"}`); code != http.StatusOK {
			t.Fatalf("PUT %q status=%d", v, code)
		}
		want := strings.ToLower(strings.TrimSpace(v))
		if got := get(); got != want {
			t.Fatalf("PUT %q 后回显 %q", v, got)
		}
	}
	for _, bad := range []string{`{"evidence_verify":"strict"}`, `{"evidence_verify":""}`, `{"evidence_verify":3}`} {
		if code := put(bad); code != http.StatusBadRequest {
			t.Fatalf("PUT %s status=%d, want 400", bad, code)
		}
	}
	if got := get(); got != "warn" {
		t.Fatalf("非法值不该落库，应仍是上一次存的 warn，实际 %q", got)
	}

	// 接线：wireTools 之后 agent 读到的就是库里的档位；改设置、删设置都即时反映。
	old := agent.EvidenceVerifyModeFn
	t.Cleanup(func() { agent.EvidenceVerifyModeFn = old })
	t.Cleanup(func() { agent.ToolResolve = nil })
	wireTools(m.pg, nil)
	if agent.EvidenceVerifyModeFn == nil {
		t.Fatal("wireTools 没有接上证据回验档位的读取器")
	}
	if got := agent.EvidenceVerifyModeFn(); got != agent.EvidenceVerifyWarn {
		t.Fatalf("库里的档位是 warn，读到 %s", got)
	}
	if code := put(`{"evidence_verify":"block"}`); code != http.StatusOK {
		t.Fatalf("PUT block status=%d", code)
	}
	if got := agent.EvidenceVerifyModeFn(); got != agent.EvidenceVerifyBlock {
		t.Fatalf("改成 block 后仍读到 %s", got)
	}
	if _, err := m.pg.Exec("DELETE FROM settings WHERE key=$1", settingEvidenceVerify); err != nil {
		t.Fatal(err)
	}
	if got := agent.EvidenceVerifyModeFn(); got != agent.EvidenceVerifyWarn {
		t.Fatalf("删掉设置后应回落 warn，读到 %s", got)
	}
}
