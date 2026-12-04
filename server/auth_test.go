package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// GetSetting 对"键不存在"和"读取出错"的返回值只差一个 error：两种情况 value 都是
// 空串。密码相关的 handler 一旦把 error 当成"还没设置密码"，就会在数据库抖动期间
// 敞开初始化入口——authInit 会放行一个未认证请求去覆盖已有的管理员密码，
// authStatus 则会把前端直接送到 /setup 去照着做这件事。
//
// 这两个测试把 handler 的连接池关掉来制造读取失败，断言两处都 fail closed。
func TestAuthStatusFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	// 关掉池子，让后续 GetSetting 返回 error 而不是 sql.ErrNoRows。
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败被当成未初始化会把用户送去 /setup 覆盖密码); body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Initialized *bool `json:"initialized"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err == nil && payload.Initialized != nil {
		t.Fatalf("读失败时不应回答 initialized，得到 %v", *payload.Initialized)
	}
}

func TestAuthInitFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	body := strings.NewReader(`{"password":"correct horse battery"}`)
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", body))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败时放行会让未认证请求覆盖已有密码); body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("读失败时不应签发 token: %s", w.Body.String())
	}
}

func TestValidatePassword(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		wantErr  bool
	}{
		{"空", "", true},
		{"七位", "1234567", true},
		{"八位", "12345678", false},
		{"八个汉字按字符数而非字节数计", "密码密码密码密码", false},
		{"三个汉字够 9 字节但只有 3 个字符", "密码强", true},
		{"72 字节", strings.Repeat("a", 72), false},
		{"73 字节超出 bcrypt 上限", strings.Repeat("a", 73), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validatePassword(tc.pw); (got != "") != tc.wantErr {
				t.Fatalf("validatePassword(%q)=%q, wantErr=%v", tc.pw, got, tc.wantErr)
			}
		})
	}
}

// signingKey 的三条规矩：密码没设置时退回文件密钥；设置了就由文件密钥与密码哈希派生，
// 于是改密码（含 reset-password.sh 直接改库）会让旧 token 立即失效；读不到密码哈希时
// 返回 nil，此时任何 token 都不放行。

func TestDeriveSigningKeyDependsOnPasswordHash(t *testing.T) {
	base := []byte("test-only-signing-key-32-characters")
	k1 := deriveSigningKey(base, "$2a$10$first-hash")
	k2 := deriveSigningKey(base, "$2a$10$second-hash")
	if len(k1) != 32 {
		t.Fatalf("派生密钥长度 %d，应为 32", len(k1))
	}
	if bytes.Equal(k1, base) || bytes.Equal(k1, k2) {
		t.Fatal("派生密钥必须同时依赖文件密钥与密码哈希")
	}
	if bytes.Equal(deriveSigningKey([]byte("another-base-key-32-characters-long"), "$2a$10$first-hash"), k1) {
		t.Fatal("换了文件密钥，派生密钥不应不变")
	}
	if !bytes.Equal(deriveSigningKey(base, "$2a$10$first-hash"), k1) {
		t.Fatal("同样的输入必须得到同样的密钥")
	}
}

func TestSigningKeyFallsBackToFileKeyWithoutPassword(t *testing.T) {
	base := []byte("test-only-signing-key-32-characters")
	t.Run("没有数据库", func(t *testing.T) {
		s := &Server{jwtKey: base}
		if got := s.signingKey(); !bytes.Equal(got, base) {
			t.Fatalf("没有数据库时应对不出绑定，得到 %q", got)
		}
	})
	t.Run("密码未设置", func(t *testing.T) {
		m := newTestManager(t, t.TempDir())
		snap := captureSettings(t, m.pg, authPassKey)
		t.Cleanup(func() { snap.restore(t) })
		if _, err := m.pg.Exec(`DELETE FROM settings WHERE key=$1`, authPassKey); err != nil {
			t.Fatal(err)
		}
		s := &Server{m: m, jwtKey: base}
		if got := s.signingKey(); !bytes.Equal(got, base) {
			t.Fatalf("密码未设置时应退回文件密钥，得到 %q", got)
		}
	})
}

func TestRequireAuthRejectsTokenSignedBeforePasswordChange(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	snap := captureSettings(t, m.pg, authPassKey)
	t.Cleanup(func() { snap.restore(t) })
	s := &Server{m: m, jwtKey: []byte("test-only-signing-key-32-characters")}
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	get := func(tok string) int {
		r := httptest.NewRequest("GET", "/api/version", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if err := m.pg.SetSetting(authPassKey, "$2a$10$first-hash"); err != nil {
		t.Fatal(err)
	}
	before, err := signJWT(s.signingKey())
	if err != nil {
		t.Fatal(err)
	}
	if code := get(before); code != http.StatusNoContent {
		t.Fatalf("改密前 token 被拒：%d", code)
	}

	if err := m.pg.SetSetting(authPassKey, "$2a$10$second-hash"); err != nil {
		t.Fatal(err)
	}
	if code := get(before); code != http.StatusUnauthorized {
		t.Fatalf("改密后旧 token 仍然有效：%d", code)
	}
	after, err := signJWT(s.signingKey())
	if err != nil {
		t.Fatal(err)
	}
	if code := get(after); code != http.StatusNoContent {
		t.Fatalf("改密后新签的 token 被拒：%d", code)
	}
}

func TestRequireAuthFailsClosedWhenPasswordUnreadable(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	s := &Server{m: m, jwtKey: []byte("test-only-signing-key-32-characters")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	// 关掉池子：读不到密码哈希时不能退回文件密钥放行。
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}
	if got := s.signingKey(); got != nil {
		t.Fatalf("读不到密码哈希时不应给出密钥，得到 %q", got)
	}
	r := httptest.NewRequest("GET", "/api/version", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.requireAuth(http.NotFoundHandler()).ServeHTTP(w, r)
	// 503 而不是 401：前端收到 401 会清掉 token 把人送去登录页，数据库抖一下不该把人踢下线。
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("读不到密码哈希时 status=%d，应为 503（任何 token 都不放行）", w.Code)
	}
}

// 上游的限流按 RemoteAddr（带端口）计数，换个连接端口就重新计数，实际拦不住爆破。
func TestAttemptLimiterKeyedByIPNotPort(t *testing.T) {
	l := newAttemptLimiter(10)
	for i := range 10 {
		if l.limited(fmt.Sprintf("10.0.0.9:%d", 40000+i)) {
			t.Fatalf("第 %d 次就被限流（上限 10）", i+1)
		}
	}
	if !l.limited("10.0.0.9:49999") {
		t.Fatal("同一 IP 第 11 次应被限流")
	}
	if l.limited("10.0.0.10:40001") {
		t.Fatal("别的 IP 不应受影响")
	}
}

// 改密接口每次都要跑一次 bcrypt 校验当前密码；持有 token 的人可以拿它爆破当前密码。
func TestAuthChangePasswordRateLimited(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	snap := captureSettings(t, m.pg, authPassKey)
	t.Cleanup(func() { snap.restore(t) })
	hash, err := bcrypt.GenerateFromPassword([]byte("old-password-1"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(authPassKey, string(hash)); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m, jwtKey: []byte("test-only-signing-key-32-characters")}
	tok, err := signJWT(s.signingKey())
	if err != nil {
		t.Fatal(err)
	}
	pwChangeLimiter = newAttemptLimiter(10)
	t.Cleanup(func() { pwChangeLimiter = newAttemptLimiter(10) })

	newReq := func(port int) *http.Request {
		r := httptest.NewRequest("POST", "/api/auth/change-password",
			strings.NewReader(`{"old_password":"wrong-password","new_password":"new-password-1"}`))
		r.Header.Set("Authorization", "Bearer "+tok)
		r.RemoteAddr = fmt.Sprintf("10.2.2.2:%d", port)
		return r
	}
	for i := range 10 {
		w := httptest.NewRecorder()
		s.authChangePassword(w, newReq(40000+i))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次当前密码错误应回 401，得到 %d", i+1, w.Code)
		}
	}
	w := httptest.NewRecorder()
	s.authChangePassword(w, newReq(49999))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("同一 IP 第 11 次应回 429，得到 %d", w.Code)
	}
}

// 改密后旧 token 立即失效；发起改密的这一侧换到新 token，不用重新登录。
func TestAuthChangePasswordIssuesFreshTokenAndRevokesOld(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	snap := captureSettings(t, m.pg, authPassKey)
	t.Cleanup(func() { snap.restore(t) })
	if _, err := m.pg.Exec(`DELETE FROM settings WHERE key=$1`, authPassKey); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m, jwtKey: []byte("test-only-signing-key-32-characters")}
	h := s.Handler()
	pwChangeLimiter = newAttemptLimiter(10)
	t.Cleanup(func() { pwChangeLimiter = newAttemptLimiter(10) })

	call := func(method, path, body, tok string) (int, map[string]any) {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, path, strings.NewReader(body))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}

	code, init := call("POST", "/api/auth/init", `{"password":"old-password-1"}`, "")
	if code != 200 || init["token"] == "" {
		t.Fatalf("init: %d %v", code, init)
	}
	oldTok := init["token"].(string)

	code, changed := call("POST", "/api/auth/change-password",
		`{"old_password":"old-password-1","new_password":"new-password-1"}`, oldTok)
	if code != 200 || changed["ok"] != true {
		t.Fatalf("change-password: %d %v", code, changed)
	}
	newTok, _ := changed["token"].(string)
	if newTok == "" || newTok == oldTok {
		t.Fatalf("改密成功应换发新的 token，得到 %q", newTok)
	}
	if code, _ := call("GET", "/api/version", "", oldTok); code != http.StatusUnauthorized {
		t.Fatalf("改密后旧 token 应失效，得到 %d", code)
	}
	if code, _ := call("GET", "/api/version", "", newTok); code != 200 {
		t.Fatalf("换发的新 token 应可用，得到 %d", code)
	}
	if code, _ := call("POST", "/api/auth/login", `{"username":"ARTEX","password":"new-password-1"}`, ""); code != 200 {
		t.Fatalf("新密码应能登录，得到 %d", code)
	}
}
