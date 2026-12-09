package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dbtest"
)

// TestSkillVisibilityFiltersGhostRows 技能可见性列表只返回当前能装配出来的 skill：
// 库里残留的、指向已删目录的行（幽灵行）在读侧被过滤掉，但不删库里的行。
// 2026-12-04 修：删 skill 目录后 skill.LoadDir 装配不到它、不报错，但可见性接口仍会
// 把这些 skill_name 返回给界面，显示成幽灵条目。
//
// 覆盖两条真正会读这份列表的接口：编辑器读 /api/agents/{key}（pgGetAgent，见
// agent-editor.tsx）与 /api/agents/{key}/visibility（pgGetAgentVisibility）。
func TestSkillVisibilityFiltersGhostRows(t *testing.T) {
	dsn := dbtest.DSN(t)
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)

	// 磁盘上只存在 alive 这一个 skill。
	skillDir := t.TempDir()
	const alive, ghost = "t-ghost-alive", "t-ghost-deleted"
	if err := os.MkdirAll(filepath.Join(skillDir, alive), 0o755); err != nil {
		t.Fatal(err)
	}
	md := "---\nname: " + alive + "\ndescription: still here\n---\nbody"
	if err := os.WriteFile(filepath.Join(skillDir, alive, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}

	ag, err := pg.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent missing: %v", err)
	}
	// 记住原可见性，用后恢复。
	orig, _ := pg.AgentSkillNames(ag.ID)
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(ag.ID, orig) })

	// 两个都写进可见性：alive 在磁盘上，ghost 已删。
	if err := pg.SetAgentSkillVisibility(ag.ID, []string{alive, ghost}); err != nil {
		t.Fatal(err)
	}
	// 先确认库里确实有幽灵行（证明过滤发生在读侧、不是数据本来就没有）。
	if names, _ := pg.AgentSkillNames(ag.ID); !containsStr(names, ghost) {
		t.Fatalf("fixture: ghost row should exist in DB, got %v", names)
	}

	s := &Server{m: &Manager{pg: pg, interceptor: intercept.New(pg)}, skillDir: skillDir, jwtKey: []byte("ghost-test-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	assertFiltered := func(t *testing.T, skill []string) {
		t.Helper()
		if !containsStr(skill, alive) {
			t.Fatalf("应保留可装配的 skill %q，得到 %v", alive, skill)
		}
		if containsStr(skill, ghost) {
			t.Fatalf("已删 skill %q 的幽灵行应被读侧过滤，得到 %v", ghost, skill)
		}
	}

	// 1) 编辑器真正读的接口：GET /api/agents/{key}（agent-editor.tsx:84）。
	t.Run("pgGetAgent", func(t *testing.T) {
		rec := get("/api/agents/planner")
		if rec.Code != 200 {
			t.Fatalf("agent detail: %d %s", rec.Code, rec.Body.String())
		}
		var body struct {
			Visibility struct {
				Skill []string `json:"skill"`
			} `json:"visibility"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		assertFiltered(t, body.Visibility.Skill)
	})

	// 2) 可见性接口：GET /api/agents/{key}/visibility。
	t.Run("pgGetAgentVisibility", func(t *testing.T) {
		rec := get("/api/agents/planner/visibility")
		if rec.Code != 200 {
			t.Fatalf("visibility: %d %s", rec.Code, rec.Body.String())
		}
		var body struct {
			Skill []string `json:"skill"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		assertFiltered(t, body.Skill)
	})

	// 读侧过滤不得删库里的行（两条接口都读过之后仍应保留 ghost 行）。
	if names, _ := pg.AgentSkillNames(ag.ID); !containsStr(names, ghost) {
		t.Fatalf("读侧过滤不应删除库里的行，ghost 行已丢失: %v", names)
	}
}

// TestSkillVisibilityFailsClosedOnRegistryError 技能登记表读不到时接口必须报错（fail-closed），
// 不能静默返回空列表：编辑器会把这份列表灌进 state，用户勾选任意技能时整份 PUT 回去，
// SetAgentSkillVisibility 先 DELETE 全部行再重插——一次读盘失败就会把该 agent 的可见性删光。
// 与 profile_path_source.go 的 fail-closed 同口径。
func TestSkillVisibilityFailsClosedOnRegistryError(t *testing.T) {
	dsn := dbtest.DSN(t)
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)

	ag, err := pg.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent missing: %v", err)
	}
	orig, _ := pg.AgentSkillNames(ag.ID)
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(ag.ID, orig) })
	// 必须让 planner 有至少一个可见技能，才会真正去读登记表（空列表直接短路返回）。
	if err := pg.SetAgentSkillVisibility(ag.ID, []string{"some-skill"}); err != nil {
		t.Fatal(err)
	}

	// 技能根目录的位置上放一个普通文件：LoadDir 必然失败。
	notDir := filepath.Join(t.TempDir(), "skills")
	if err := os.WriteFile(notDir, []byte("not a directory"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{pg: pg, interceptor: intercept.New(pg)}, skillDir: notDir, jwtKey: []byte("ghost-failclosed-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/agents/planner", "/api/agents/planner/visibility"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("%s: 登记表读不到时应 500（fail-closed），得到 %d %s", path, rec.Code, rec.Body.String())
		}
	}
	// fail-closed 不应改动库里的行。
	if names, _ := pg.AgentSkillNames(ag.ID); !containsStr(names, "some-skill") {
		t.Fatalf("fail-closed 不应改动库里的可见性行，得到 %v", names)
	}
}

// TestSkillVisibilityFailsClosedOnUnreadableSkillMD skill.LoadDir 对「SKILL.md 存在但读失败」
// 是静默 continue（.custom/norma/skill/skill.go:252-255）——该 skill 不进 Registry，若照常
// 过滤就会被当成幽灵行从返回列表里剔除，用户再勾选任意技能就把它的可见性永久删掉。这里造
// 「目录里有 SKILL.md、但它不是可读文件」（把 SKILL.md 做成目录：os.Stat 成功、os.ReadFile 失败），
// 断言两个读接口都 fail-closed 返回 500、且库行不变。原来只测「根目录列不出来」的用例覆盖不到
// 这条（撤掉修复它仍绿）。
func TestSkillVisibilityFailsClosedOnUnreadableSkillMD(t *testing.T) {
	dsn := dbtest.DSN(t)
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)

	ag, err := pg.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent missing: %v", err)
	}
	orig, _ := pg.AgentSkillNames(ag.ID)
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(ag.ID, orig) })
	if err := pg.SetAgentSkillVisibility(ag.ID, []string{"broken-skill"}); err != nil {
		t.Fatal(err)
	}

	// <skillDir>/broken-skill/SKILL.md —— SKILL.md 本身是个目录：ReadDir 能看到 broken-skill，
	// os.Stat(SKILL.md) 成功（是目录），LoadDir 的 os.ReadFile(SKILL.md) 失败并静默跳过它。
	skillDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(skillDir, "broken-skill", "SKILL.md"), 0o755); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{pg: pg, interceptor: intercept.New(pg)}, skillDir: skillDir, jwtKey: []byte("ghost-unreadable-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/agents/planner", "/api/agents/planner/visibility"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("%s: SKILL.md 读失败时应 500（fail-closed），得到 %d %s", path, rec.Code, rec.Body.String())
		}
	}
	if names, _ := pg.AgentSkillNames(ag.ID); !containsStr(names, "broken-skill") {
		t.Fatalf("fail-closed 不应改动库里的可见性行，得到 %v", names)
	}
}

// TestSkillVisibilityToleratesShadowedSkillDirs 技能根目录里残留「同名备份目录」或
// 「替换残留的 .trash- 目录」时，可见性接口不得 500。这类目录含 SKILL.md，但它的
// frontmatter 名字与正主相同，skill.LoadDir 按名字登记时后到者覆盖（.custom/norma/
// skill/skill.go:75-80），于是「正主目录」或「.trash 目录」不在 Registry 的目录集合里。
// 交叉核对不能把这种「同名覆盖」当成 SKILL.md 读失败 fail-closed：该名字仍在登记表里，
// 不会被当幽灵行滤掉，也就没有「空列表 → 整表替换」删行的风险，应放行。
//
// 回归背景：K7 第一版的交叉核对对所有「有 SKILL.md 却不在 registry」的目录一律报错，
// 导致技能根目录里只要留一个带 SKILL.md 的备份/.trash 目录，所有挂了技能可见性的 agent
// 的 GET /api/agents/{key} 与 /api/agents/{key}/visibility 都 500，整个 agent 编辑器不可用。
func TestSkillVisibilityToleratesShadowedSkillDirs(t *testing.T) {
	dsn := dbtest.DSN(t)
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)

	ag, err := pg.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent missing: %v", err)
	}
	orig, _ := pg.AgentSkillNames(ag.ID)
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(ag.ID, orig) })

	writeSkill := func(t *testing.T, dir, name string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		md := "---\nname: " + name + "\ndescription: shadow test\n---\nbody"
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(md), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name  string
		skill string
		extra string // 含 SKILL.md、但同名覆盖了正主的残留目录
	}{
		// fsUploadSkill 覆盖安装时把旧目录 rename 成 .trash-<name>-<ts>，RemoveAll 失败就留下。
		{"trash 残留目录", "t-shadow-x", ".trash-t-shadow-x-abc123"},
		// 技能根目录里留了手工/脚本生成的同名备份目录（如 ddddocr.before-20261204）。
		{"同名备份目录", "t-shadow-alive", "t-shadow-alive.before-20261204"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			skillDir := t.TempDir()
			writeSkill(t, filepath.Join(skillDir, tc.skill), tc.skill)
			writeSkill(t, filepath.Join(skillDir, tc.extra), tc.skill) // 同 frontmatter 名 → 覆盖正主

			if err := pg.SetAgentSkillVisibility(ag.ID, []string{tc.skill}); err != nil {
				t.Fatal(err)
			}

			s := &Server{m: &Manager{pg: pg, interceptor: intercept.New(pg)}, skillDir: skillDir, jwtKey: []byte("ghost-shadow-key")}
			h := s.Handler()
			token, err := signJWT(s.jwtKey)
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{"/api/agents/planner", "/api/agents/planner/visibility"} {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				req.Header.Set("Authorization", "Bearer "+token)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != 200 {
					t.Fatalf("%s: 同名覆盖目录不应让接口 500，得到 %d %s", path, rec.Code, rec.Body.String())
				}
				var body struct {
					Skill      []string `json:"skill"`
					Visibility struct {
						Skill []string `json:"skill"`
					} `json:"visibility"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				got := body.Skill
				if got == nil {
					got = body.Visibility.Skill
				}
				if !containsStr(got, tc.skill) {
					t.Fatalf("%s: 同名覆盖后该 skill 仍在登记表，应保留，得到 %v", path, got)
				}
			}
		})
	}
}

// TestAgentDetailRegistryUnavailableCode 技能登记表读失败时，GET /api/agents/{key} 的错误响应
// 必须带一个稳定的机器可读错误码（registry_unavailable），让界面能把「读取失败、稍后重试就好」
// 与「Agent 不存在」区分开（web/src/components/agent-editor.tsx 原来一律显示「未找到 Agent」）。
// 同时仍然 fail-closed：响应体里不得出现 visibility（不能把读不到当成空列表）。
// 「Agent 不存在」保持原来的 404 且不带错误码。
func TestAgentDetailRegistryUnavailableCode(t *testing.T) {
	dsn := dbtest.DSN(t)
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)

	ag, err := pg.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent missing: %v", err)
	}
	orig, _ := pg.AgentSkillNames(ag.ID)
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(ag.ID, orig) })
	if err := pg.SetAgentSkillVisibility(ag.ID, []string{"some-skill"}); err != nil {
		t.Fatal(err)
	}

	// 技能根目录的位置上放一个普通文件：LoadDir 必然失败（与 fails-closed 用例同一手法）。
	notDir := filepath.Join(t.TempDir(), "skills")
	if err := os.WriteFile(notDir, []byte("not a directory"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{pg: pg, interceptor: intercept.New(pg)}, skillDir: notDir, jwtKey: []byte("ghost-code-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1) 编辑器读的接口：登记表读失败 → 500 + code=registry_unavailable，且不回 visibility。
	rec := get("/api/agents/planner")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("登记表读不到时应 500，得到 %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Error      string          `json:"error"`
		Code       string          `json:"code"`
		Visibility json.RawMessage `json:"visibility"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != "registry_unavailable" {
		t.Fatalf("读登记表失败应带 code=registry_unavailable，得到 code=%q body=%s", body.Code, rec.Body.String())
	}
	if len(body.Visibility) != 0 {
		t.Fatalf("读失败不得返回 visibility（fail-closed），得到 %s", string(body.Visibility))
	}

	// 2) 同一个失败在可见性接口上也要能区分（前端与总控都按同一份契约读）。
	rec = get("/api/agents/planner/visibility")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("visibility: 登记表读不到时应 500，得到 %d %s", rec.Code, rec.Body.String())
	}
	body = struct {
		Error      string          `json:"error"`
		Code       string          `json:"code"`
		Visibility json.RawMessage `json:"visibility"`
	}{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != "registry_unavailable" {
		t.Fatalf("visibility: 应带 code=registry_unavailable，得到 code=%q body=%s", body.Code, rec.Body.String())
	}

	// 3) 「Agent 不存在」保持原样：404、不带错误码。
	rec = get("/api/agents/no-such-agent")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在的 agent 应 404，得到 %d %s", rec.Code, rec.Body.String())
	}
	var nf struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &nf); err != nil {
		t.Fatal(err)
	}
	if nf.Code != "" {
		t.Fatalf("「Agent 不存在」不应带错误码，得到 code=%q", nf.Code)
	}
}

func containsStr(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// TestSkillVisibilityFailsClosedOnDBReadError 读库出错时两个读接口都必须 500，不能把错误
// 悄悄当成空列表返回：编辑器拿到空列表后，用户一勾选就把整份 PUT 回去，而
// SetAgentSkillVisibility 先 DELETE 全部行再重插（db/config.go:1016-1035），会把该 agent 的
// 可见性整批删掉且无提示。
//
// 回归背景（S-K7-1）：K7 修好之前这两处是 `mcp, _ := pg.AgentVisible(...)` /
// `sk, _ := pg.AgentSkillNames(...)`（server/server_mgmt.go:496-505、:740-749），全仓没有
// 任何用例让这两个查询返回错误——改回去不会有一条用例变红。这里把可见性表临时改名，
// 让查询必然报错，断言两个接口都 500 且库里的行原样保留（agents 表不动，
// GetAgentByKey 仍成功，接口能走到读可见性这一步）。
func TestSkillVisibilityFailsClosedOnDBReadError(t *testing.T) {
	dsn := dbtest.DSN(t)
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)

	ag, err := pg.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent missing: %v", err)
	}
	origSkill, _ := pg.AgentSkillNames(ag.ID)
	origMCP, _ := pg.AgentVisible(ag.ID, "mcp")
	t.Cleanup(func() {
		_ = pg.SetAgentSkillVisibility(ag.ID, origSkill)
		_ = pg.SetAgentVisibilityKind(ag.ID, "mcp", origMCP)
	})

	// 磁盘上有一个真 skill，保证正常路径的 200 不是「空列表短路」。
	skillDir := t.TempDir()
	const alive = "t-dbread-alive"
	if err := os.MkdirAll(filepath.Join(skillDir, alive), 0o755); err != nil {
		t.Fatal(err)
	}
	md := "---\nname: " + alive + "\ndescription: db read error test\n---\nbody"
	if err := os.WriteFile(filepath.Join(skillDir, alive, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetAgentSkillVisibility(ag.ID, []string{alive}); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{pg: pg, interceptor: intercept.New(pg)}, skillDir: skillDir, jwtKey: []byte("ghost-dbread-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{"/api/agents/planner", "/api/agents/planner/visibility"}
	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 正常路径先确认 200（否则「500」可能只是别的原因）。
	for _, path := range paths {
		if rec := get(path); rec.Code != 200 {
			t.Fatalf("%s: 正常路径应 200，得到 %d %s", path, rec.Code, rec.Body.String())
		}
	}

	// renameTable 临时把一张可见性表改名，返回恢复函数。恢复必须真的把表改回来，
	// 否则后续用例与整个包都会因「表不存在」失败。
	renameTable := func(t *testing.T, table, parked string) {
		t.Helper()
		// 上一次被 kill 的用例可能把表留在改名状态：先恢复，避免本用例自己造出
		// 「目标表不存在、临时表已存在」的死局。
		var parkedExists, targetExists bool
		if err := pg.QueryRow(`SELECT to_regclass($1) IS NOT NULL, to_regclass($2) IS NOT NULL`, parked, table).Scan(&parkedExists, &targetExists); err != nil {
			t.Fatalf("inspect tables: %v", err)
		}
		if parkedExists && !targetExists {
			if _, err := pg.Exec(`ALTER TABLE ` + parked + ` RENAME TO ` + table); err != nil {
				t.Fatalf("restore leftover table %s: %v", parked, err)
			}
		}
		if _, err := pg.Exec(`ALTER TABLE ` + table + ` RENAME TO ` + parked); err != nil {
			t.Fatalf("park table %s: %v", table, err)
		}
		t.Cleanup(func() {
			if _, err := pg.Exec(`ALTER TABLE ` + parked + ` RENAME TO ` + table); err != nil {
				t.Errorf("restore table %s: %v", table, err)
			}
		})
	}

	t.Run("技能可见性读失败", func(t *testing.T) {
		renameTable(t, "agent_skill_visibility", "agent_skill_visibility_r3tmp")
		for _, path := range paths {
			rec := get(path)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("%s: 读技能可见性失败时应 500（fail-closed），得到 %d %s", path, rec.Code, rec.Body.String())
			}
		}
		// 读失败不得改动库里的行：改名回来再查一次。
	})

	t.Run("MCP 可见性读失败", func(t *testing.T) {
		renameTable(t, "agent_visibility", "agent_visibility_r3tmp")
		for _, path := range paths {
			rec := get(path)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("%s: 读 MCP 可见性失败时应 500（fail-closed），得到 %d %s", path, rec.Code, rec.Body.String())
			}
		}
	})

	// 两个子用例都跑完（表已恢复），库里原有的行必须原样还在。
	if names, err := pg.AgentSkillNames(ag.ID); err != nil || !containsStr(names, alive) {
		t.Fatalf("读失败不应改动技能可见性行：names=%v err=%v", names, err)
	}
}
