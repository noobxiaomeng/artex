package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dbtest"
)

// newClassHTTPFixture 建一个只连隔离库的 Server + token，供本文件两组用例共用。
// 只用 HTTP + 裸 SQL 回读，不引用任何新 Go 符号（见计划修订 D）。
func newClassHTTPFixture(t *testing.T) (*Server, *db.DB, string) {
	t.Helper()
	d, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	assertIsolatedPostgres(t, d)
	m := &Manager{pg: d, interceptor: intercept.New(d)}
	s := &Server{m: m, jwtKey: []byte("intercept-rule-class-test-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, d, token
}

func classBaseBody() map[string]any {
	return map[string]any{
		"name":            "class-http-fixture",
		"match_target":    "tool_input",
		"match_type":      "regex",
		"pattern":         `\brm\b`,
		"action":          "deny",
		"priority":        1,
		"enabled":         true,
		"timeout_enabled": false,
		"timeout_seconds": 0,
		"timeout_action":  "deny",
	}
}

func doClassJSON(t *testing.T, h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestInterceptRuleClassHTTP(t *testing.T) {
	s, d, token := newClassHTTPFixture(t)
	h := s.Handler()

	// 1) class=target_destructive → 200，响应 class 一致
	body1 := classBaseBody()
	body1["name"] = "class-http-target"
	body1["class"] = "target_destructive"
	rec := doClassJSON(t, h, http.MethodPost, "/api/intercept/rules", token, body1)
	if rec.Code != 200 {
		t.Fatalf("create target: %d %s", rec.Code, rec.Body.String())
	}
	var resp1 map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp1); err != nil {
		t.Fatal(err)
	}
	id1 := int64(resp1["id"].(float64))
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, id1) })
	if got, ok := resp1["class"]; !ok || got != "target_destructive" {
		t.Fatalf("create target class=%v ok=%v want=target_destructive", got, ok)
	}

	// 2) 不带 class → 200，响应 class == custom
	body2 := classBaseBody()
	body2["name"] = "class-http-default"
	rec = doClassJSON(t, h, http.MethodPost, "/api/intercept/rules", token, body2)
	if rec.Code != 200 {
		t.Fatalf("create default: %d %s", rec.Code, rec.Body.String())
	}
	var resp2 map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp2); err != nil {
		t.Fatal(err)
	}
	id2 := int64(resp2["id"].(float64))
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, id2) })
	if got, ok := resp2["class"]; !ok || got != "custom" {
		t.Fatalf("create default class=%v ok=%v want=custom", got, ok)
	}

	// 3) 显式 class="" → 200，响应 class == ""
	body3 := classBaseBody()
	body3["name"] = "class-http-empty"
	body3["class"] = ""
	rec = doClassJSON(t, h, http.MethodPost, "/api/intercept/rules", token, body3)
	if rec.Code != 200 {
		t.Fatalf("create empty: %d %s", rec.Code, rec.Body.String())
	}
	var resp3 map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp3); err != nil {
		t.Fatal(err)
	}
	id3 := int64(resp3["id"].(float64))
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, id3) })
	if got, ok := resp3["class"]; !ok || got != "" {
		t.Fatalf("create empty class=%v ok=%v want=\"\"", got, ok)
	}

	// 4) class=bogus → 400
	body4 := classBaseBody()
	body4["name"] = "class-http-bogus"
	body4["class"] = "bogus"
	if rec := doClassJSON(t, h, http.MethodPost, "/api/intercept/rules", token, body4); rec.Code != 400 {
		t.Fatalf("class=bogus 应 400，实得 %d %s", rec.Code, rec.Body.String())
	}

	// 5) class=HOST_SELF → 400（大小写敏感）
	body5 := classBaseBody()
	body5["name"] = "class-http-upper"
	body5["class"] = "HOST_SELF"
	if rec := doClassJSON(t, h, http.MethodPost, "/api/intercept/rules", token, body5); rec.Code != 400 {
		t.Fatalf("class=HOST_SELF 应 400，实得 %d %s", rec.Code, rec.Body.String())
	}

	// 6) 直查库，与响应一致
	var dbClass string
	if err := d.QueryRow(`SELECT class FROM intercept_rules WHERE id=$1`, id1).Scan(&dbClass); err != nil {
		t.Fatal(err)
	}
	if dbClass != "target_destructive" {
		t.Fatalf("库里 class=%q want=target_destructive", dbClass)
	}
}

func TestInterceptRuleClassHTTPPreservesOnUpdate(t *testing.T) {
	s, d, token := newClassHTTPFixture(t)
	h := s.Handler()

	// 1) 裸 SQL 建一条 class=target_destructive 的规则（红态这里会报 class 列不存在 → Fatal）。
	var id int64
	err := d.QueryRow(`INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type,
		pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, class)
		VALUES('class-update-fixture', true, 1, 'tool_input', 'string', 'fixture', 'deny', 'fixture', false, 0, 'deny', 'target_destructive')
		RETURNING id`).Scan(&id)
	if err != nil {
		t.Fatalf("insert fixture: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, id) })

	// 2) PUT 不带 class 键 → 200，响应 class 仍 target_destructive，库里也没被清。
	putBody := map[string]any{
		"name":            "class-update-fixture",
		"match_target":    "tool_input",
		"match_type":      "string",
		"pattern":         "fixture",
		"action":          "deny",
		"message":         "fixture",
		"priority":        1,
		"enabled":         true,
		"timeout_enabled": false,
		"timeout_seconds": 0,
		"timeout_action":  "deny",
	}
	rec := doClassJSON(t, h, http.MethodPut, "/api/intercept/rules/"+strconv.FormatInt(id, 10), token, putBody)
	if rec.Code != 200 {
		t.Fatalf("update no-class: %d %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if got := resp["class"]; got != "target_destructive" {
		t.Fatalf("update 无 class 键后响应 class=%v want=target_destructive", got)
	}
	var dbClass string
	if err := d.QueryRow(`SELECT class FROM intercept_rules WHERE id=$1`, id).Scan(&dbClass); err != nil {
		t.Fatal(err)
	}
	if dbClass != "target_destructive" {
		t.Fatalf("update 无 class 键后库里 class=%q want=target_destructive（不得被清空）", dbClass)
	}

	// 3) PUT 带 class=host_self → host_self
	putBody["class"] = "host_self"
	rec = doClassJSON(t, h, http.MethodPut, "/api/intercept/rules/"+strconv.FormatInt(id, 10), token, putBody)
	if rec.Code != 200 {
		t.Fatalf("update host_self: %d %s", rec.Code, rec.Body.String())
	}
	if err := d.QueryRow(`SELECT class FROM intercept_rules WHERE id=$1`, id).Scan(&dbClass); err != nil {
		t.Fatal(err)
	}
	if dbClass != "host_self" {
		t.Fatalf("update host_self 后库里 class=%q", dbClass)
	}

	// 4) PUT 带 class="" → 显式清空
	putBody["class"] = ""
	rec = doClassJSON(t, h, http.MethodPut, "/api/intercept/rules/"+strconv.FormatInt(id, 10), token, putBody)
	if rec.Code != 200 {
		t.Fatalf("update empty: %d %s", rec.Code, rec.Body.String())
	}
	if err := d.QueryRow(`SELECT class FROM intercept_rules WHERE id=$1`, id).Scan(&dbClass); err != nil {
		t.Fatal(err)
	}
	if dbClass != "" {
		t.Fatalf("update 显式空串后库里 class=%q want=\"\"", dbClass)
	}

	// 5) PUT 同时改 pattern/priority、不带 class → class 不变（先写回 target_destructive 再验证）
	putBody["class"] = "target_destructive"
	if rec := doClassJSON(t, h, http.MethodPut, "/api/intercept/rules/"+strconv.FormatInt(id, 10), token, putBody); rec.Code != 200 {
		t.Fatalf("update reset: %d %s", rec.Code, rec.Body.String())
	}
	delete(putBody, "class")
	putBody["pattern"] = "changed"
	putBody["priority"] = 5
	rec = doClassJSON(t, h, http.MethodPut, "/api/intercept/rules/"+strconv.FormatInt(id, 10), token, putBody)
	if rec.Code != 200 {
		t.Fatalf("update other fields: %d %s", rec.Code, rec.Body.String())
	}
	var finalClass, finalPattern string
	var finalPriority int
	if err := d.QueryRow(`SELECT class, pattern, priority FROM intercept_rules WHERE id=$1`, id).Scan(&finalClass, &finalPattern, &finalPriority); err != nil {
		t.Fatal(err)
	}
	if finalClass != "target_destructive" {
		t.Fatalf("改其它字段后 class=%q want=target_destructive", finalClass)
	}
	if finalPattern != "changed" || finalPriority != 5 {
		t.Fatalf("其它字段未生效：pattern=%q priority=%d", finalPattern, finalPriority)
	}
}
