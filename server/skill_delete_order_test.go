package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dbtest"
)

// fsDeleteSkill 的两步（删目录、清可见性行）顺序：必须先删目录、成功后再清行。
// 反过来时目录删失败（Windows 上文件被占用就会失败）会留下「目录还在、可见性行已经
// 没了」，于是所有 agent 都装配不到这个 skill，只能靠重试删除/界面重新勾选/重启重播种
// 来恢复。这里把目录删除钉死成失败，断言可见性行仍在。
func TestFSDeleteSkillKeepsVisibilityWhenRemoveFails(t *testing.T) {
	dsn := dbtest.DSN(t)
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)

	skillDir := t.TempDir()
	const skill = "t-del-order-skill"
	if err := os.MkdirAll(filepath.Join(skillDir, skill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, skill, "SKILL.md"),
		[]byte("---\nname: "+skill+"\ndescription: delete order\n---\nbody"), 0o644); err != nil {
		t.Fatal(err)
	}

	ag, err := pg.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent missing: %v", err)
	}
	orig, _ := pg.AgentSkillNames(ag.ID)
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(ag.ID, orig) })
	if err := pg.SetAgentSkillVisibility(ag.ID, append(orig, skill)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM agent_skill_visibility WHERE skill_name=$1`, skill) })

	// 目录删除失败（等价于 Windows 上文件被占用）。
	oldRemove := removeSkillDir
	removeSkillDir = func(string) error { return os.ErrPermission }
	t.Cleanup(func() { removeSkillDir = oldRemove })

	s := &Server{m: &Manager{pg: pg, interceptor: intercept.New(pg)}, skillDir: skillDir, jwtKey: []byte("del-order-test-key")}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("DELETE", "/api/skills/"+skill, nil)
	req.SetPathValue("name", skill)
	s.fsDeleteSkill(w, req)

	if w.Code != 500 {
		t.Fatalf("目录删不掉时应回 500，得到 %d：%s", w.Code, w.Body.String())
	}
	names, err := pg.AgentSkillNames(ag.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !containsStr(names, skill) {
		t.Fatalf("目录删除失败时可见性行已被清掉（skill 目录还在却没人装配得到）：%v", names)
	}
	if _, err := os.Stat(filepath.Join(skillDir, skill)); err != nil {
		t.Fatalf("fixture: 目录应仍在：%v", err)
	}
}

// 正常路径：目录删掉后可见性行一起清掉。
func TestFSDeleteSkillRemovesDirThenVisibility(t *testing.T) {
	dsn := dbtest.DSN(t)
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)

	skillDir := t.TempDir()
	const skill = "t-del-ok-skill"
	if err := os.MkdirAll(filepath.Join(skillDir, skill), 0o755); err != nil {
		t.Fatal(err)
	}
	ag, err := pg.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent missing: %v", err)
	}
	orig, _ := pg.AgentSkillNames(ag.ID)
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(ag.ID, orig) })
	if err := pg.SetAgentSkillVisibility(ag.ID, append(orig, skill)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM agent_skill_visibility WHERE skill_name=$1`, skill) })

	s := &Server{m: &Manager{pg: pg, interceptor: intercept.New(pg)}, skillDir: skillDir, jwtKey: []byte("del-ok-test-key")}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("DELETE", "/api/skills/"+skill, nil)
	req.SetPathValue("name", skill)
	s.fsDeleteSkill(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("删除应成功，得到 %d：%s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(skillDir, skill)); !os.IsNotExist(err) {
		t.Fatalf("目录应已删除：%v", err)
	}
	names, err := pg.AgentSkillNames(ag.ID)
	if err != nil {
		t.Fatal(err)
	}
	if containsStr(names, skill) {
		t.Fatalf("目录删掉后可见性行应一并清掉：%v", names)
	}
}
