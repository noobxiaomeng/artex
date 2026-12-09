package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/Autumn-27/artex/taskprofile"
)

// 档位禁用项的磁盘路径来源（任务 19）。用例都连隔离库；禁用清单的真值来源是 DB 当前
// 快照，ctx 上那份 Runtime 只用来判「这个任务挂没挂档位」。

// profilePathTestRoots 把两个包级根目录指到临时目录，返回 (skillRoot, dataRoot)。
// 每个用例用自己的临时目录，避免互相串；t.Cleanup 还原，避免污染同包其它用例。
func profilePathTestRoots(t *testing.T) (string, string) {
	t.Helper()
	skillRoot, dataRoot := t.TempDir(), t.TempDir()
	oldSkill, oldData := profileSkillRoot(), profileDataRoot()
	setProfilePathRoots(skillRoot, dataRoot)
	t.Cleanup(func() { setProfilePathRoots(oldSkill, oldData) })
	return skillRoot, dataRoot
}

// writeSkill 在技能根目录下造一个目录型技能（<root>/<name>/SKILL.md）。
func writeSkill(t *testing.T, root, name string) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := "---\nname: " + name + "\ndescription: fixture\n---\nfixture body\n"
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// snapshotWithDisabled 取指定档位的定义，改三张禁用表后生成快照（信封 key 仍是原档位）。
func snapshotWithDisabled(t *testing.T, key string, skills, mcps []string) json.RawMessage {
	t.Helper()
	def, err := taskprofile.Load(key)
	if err != nil {
		t.Fatalf("load %s: %v", key, err)
	}
	edited := *def
	edited.Tools.DisabledSkills = skills
	edited.Tools.DisabledMCP = mcps
	raw, err := db.MarshalProfileSnapshot(&edited)
	if err != nil {
		t.Fatalf("MarshalProfileSnapshot: %v", err)
	}
	return raw
}

// taskCtxWithID 只放任务 id（不放 Runtime），模拟「运行中换档后 DB 已改、ctx 未变」。
func taskCtxWithID(taskID int64) context.Context {
	return intercept.WithTaskContext(context.Background(), strconv.FormatInt(taskID, 10), "", nil)
}

func rootPaths(paths guard.ProfilePaths) []string {
	out := make([]string, 0, len(paths.Roots))
	for _, r := range paths.Roots {
		out = append(out, r.Path)
	}
	return out
}

// TestDisabledPathSourceEmptyWithoutProfile 钉住关注点 3 的两半：没挂档位（task id 0 且
// ctx 无 Runtime）不读库、不读盘；挂了空禁用表的档位（SRC）读一次库后返回空、不读盘。
// 2026-12-04 起三档里只有红队档有禁用项，通用与 SRC 都是空表（红队档走全流程，见
// TestDisabledPathSourceRedteamProtectsFofaSrc）。
func TestDisabledPathSourceEmptyWithoutProfile(t *testing.T) {
	// 第一半：pg 传 nil。真去读库会立刻炸，所以「不读库」是可断言的。
	noProfile := newProfilePathSource(nil, filepath.Join(t.TempDir(), "no-such-skills"), t.TempDir())
	paths, err := noProfile.DisabledPaths(context.Background())
	if err != nil {
		t.Fatalf("没挂档位时不该报错: %v", err)
	}
	if len(paths.Roots) != 0 || len(paths.Bases) != 0 {
		t.Fatalf("没挂档位时应返回空 ProfilePaths，got %+v", paths)
	}

	// 第二半：挂了 SRC 档（禁用表为空），读一次库确认后放行，技能根目录不存在也不报错。
	skillRoot, dataRoot := profilePathTestRoots(t)
	missing := filepath.Join(skillRoot, "does-not-exist")
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)
	id := createProfileTask(t, pg, "src")

	srcDef, err := taskprofile.Load("src")
	if err != nil {
		t.Fatal(err)
	}
	if len(srcDef.Tools.DisabledSkills) != 0 || len(srcDef.Tools.DisabledMCP) != 0 || len(srcDef.Tools.DisabledTools) != 0 {
		t.Fatalf("本用例要一个空禁用表的档位，SRC 档现在不是了: %+v", srcDef.Tools)
	}
	ctx := taskprofile.WithRuntime(taskCtxWithID(id), taskprofile.RuntimeFromDefinition(srcDef))
	src := newProfilePathSource(pg, missing, dataRoot)
	paths, err = src.DisabledPaths(ctx)
	if err != nil {
		t.Fatalf("禁用表为空时不该报错: %v", err)
	}
	if len(paths.Roots) != 0 {
		t.Fatalf("SRC 档不该有禁用路径，got %v", paths.Roots)
	}
	if paths.Profile != "src" {
		t.Fatalf("Profile 应报出读到的档位 key，got %q", paths.Profile)
	}
	// 空清单到此为止：不解析基准目录（CTA「清单为空时不读盘、不解析路径」）。
	if len(paths.Bases) != 0 {
		t.Fatalf("禁用表为空时不该解析基准目录，got %v", paths.Bases)
	}
}

// TestDisabledPathSourceRedteamProtectsFofaSrc 红队档从 2026-12-04 起禁了 fofa-src（三档里唯一的
// 技能禁用项）：用真 yaml 建的红队档任务，fofa-src 的目录要进 Roots——模型绕开 Skill 工具直接读它的
// 文件也不行；别的技能目录不进。
func TestDisabledPathSourceRedteamProtectsFofaSrc(t *testing.T) {
	skillRoot, dataRoot := profilePathTestRoots(t)
	writeSkill(t, skillRoot, "fofa-src")
	writeSkill(t, skillRoot, "api-recon")

	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)
	id := createProfileTask(t, pg, "redteam")

	src := newProfilePathSource(pg, skillRoot, dataRoot)
	paths, err := src.DisabledPaths(taskCtxWithID(id))
	if err != nil {
		t.Fatalf("DisabledPaths: %v", err)
	}
	roots := rootPaths(paths)
	if len(roots) != 1 || !hasPathSuffix(roots, filepath.Join(skillRoot, "fofa-src")) {
		t.Fatalf("红队档应只把 fofa-src 的目录纳入 Roots，got %v", roots)
	}
	if paths.Profile != "redteam" {
		t.Fatalf("Profile 应报出读到的档位 key，got %q", paths.Profile)
	}
}

// TestDisabledPathSourceReadsDBCurrentSnapshot 钉住关注点 2 的核心：判定清单取 DB 当前快照，
// 不取 ctx 上那份启动时的副本。换档后 DB 已改、ctx 未变，来源必须看到新清单。
func TestDisabledPathSourceReadsDBCurrentSnapshot(t *testing.T) {
	skillRoot, dataRoot := profilePathTestRoots(t)
	writeSkill(t, skillRoot, "fofa-src")
	writeSkill(t, skillRoot, "web-fingerprint-fofa")

	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)
	id := createProfileTask(t, pg, "redteam")

	src := newProfilePathSource(pg, skillRoot, dataRoot)
	// ctx 上只放 task id（不放 Runtime）：这就是「运行中换档后 ctx 还是旧的那份」。
	paths, err := src.DisabledPaths(taskCtxWithID(id))
	if err != nil {
		t.Fatalf("读 DB 当前快照失败: %v", err)
	}
	roots := rootPaths(paths)
	if !hasPathSuffix(roots, filepath.Join(skillRoot, "fofa-src")) {
		t.Fatalf("红队档应把被禁的 fofa-src 目录纳入 Roots，got %v", roots)
	}
	if hasPathSuffix(roots, filepath.Join(skillRoot, "web-fingerprint-fofa")) {
		t.Fatalf("红队档没有禁 web-fingerprint-fofa，它的目录不该进 Roots，got %v", roots)
	}
	// 禁用表非空 → 必须给出基准目录（任务目录及其上级兜底）：相对路径靠它们解析。
	if len(paths.Bases) == 0 {
		t.Fatal("清单非空时必须给出基准目录")
	}
	if !hasPathSuffix(paths.Bases, filepath.Join(dataRoot, "tasks", fmt.Sprint(id))) {
		t.Fatalf("基准目录应含任务目录兜底，got %v", paths.Bases)
	}

	// 换回通用档（DB 已改）：同一条查询必须立即看不到禁用路径——ctx 里仍可能是旧的红队 Runtime。
	generalSnap := snapshotWithDisabled(t, "general", nil, nil)
	if err := pg.SetTaskProfile(id, "general", "standard", generalSnap); err != nil {
		t.Fatalf("换回通用档: %v", err)
	}
	oldRedCtx := taskprofile.WithRuntime(taskCtxWithID(id), redteamRuntimeT(t))
	paths, err = src.DisabledPaths(oldRedCtx)
	if err != nil {
		t.Fatalf("换档后读取失败: %v", err)
	}
	if len(paths.Roots) != 0 {
		t.Fatalf("换回通用档后同一条查询必须放行（不清单来自 ctx 副本），got %v", paths.Roots)
	}
}

// redteamRuntimeT 造一份红队 Runtime，供「ctx 落后于 DB」的用例使用。
func redteamRuntimeT(t *testing.T) *taskprofile.Runtime {
	t.Helper()
	def, err := taskprofile.Load("redteam")
	if err != nil {
		t.Fatalf("load redteam: %v", err)
	}
	return taskprofile.RuntimeFromDefinition(def)
}

func hasPathSuffix(list []string, want string) bool {
	want = strings.ToLower(filepath.ToSlash(want))
	for _, p := range list {
		if strings.ToLower(filepath.ToSlash(p)) == want {
			return true
		}
	}
	return false
}

// TestDisabledPathSourceMapsSkillDirs 钉住「禁用技能名 → 磁盘路径」的映射：目录型技能取
// 它的目录、平铺 *.md 技能取那个文件、找不到的跳过、技能根目录本身永不入列。
func TestDisabledPathSourceMapsSkillDirs(t *testing.T) {
	skillRoot, dataRoot := profilePathTestRoots(t)
	writeSkill(t, skillRoot, "fofa-src")
	writeSkill(t, skillRoot, "fofa-src-v2") // 兄弟目录，不该被选中
	flat := filepath.Join(skillRoot, "flat-skill.md")
	if err := os.WriteFile(flat, []byte("---\nname: flat-skill\n---\nbody\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)
	id := createProfileTask(t, pg, "redteam")
	snap := snapshotWithDisabled(t, "redteam", []string{"fofa-src", "flat-skill", "no-such-skill"}, nil)
	if _, err := pg.Exec(`UPDATE tasks SET profile_snapshot=$2::jsonb WHERE id=$1`, id, string(snap)); err != nil {
		t.Fatal(err)
	}

	src := newProfilePathSource(pg, skillRoot, dataRoot)
	paths, err := src.DisabledPaths(taskCtxWithID(id))
	if err != nil {
		t.Fatalf("DisabledPaths: %v", err)
	}
	roots := rootPaths(paths)
	if len(roots) != 2 {
		t.Fatalf("应只有目录型 fofa-src 与平铺 flat-skill.md 两条，got %v", roots)
	}
	if !hasPathSuffix(roots, filepath.Join(skillRoot, "fofa-src")) {
		t.Errorf("缺目录型技能 %v", roots)
	}
	if !hasPathSuffix(roots, flat) {
		t.Errorf("缺平铺技能 %s，got %v", flat, roots)
	}
	var labels []string
	for _, r := range paths.Roots {
		labels = append(labels, r.Label)
		if r.Kind != "技能" {
			t.Errorf("技能根的 Kind 应为 技能，got %q", r.Kind)
		}
		if strings.EqualFold(filepath.Clean(r.Path), filepath.Clean(skillRoot)) {
			t.Fatalf("技能根目录本身不许进 Roots（那等于拦掉全部技能）：%v", roots)
		}
	}
	if !stringIn(labels, "fofa-src") || !stringIn(labels, "flat-skill") {
		t.Fatalf("Roots 的 Label 应是被禁技能名，got %v", labels)
	}
}

func stringIn(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// TestDisabledPathSourceMapsMCPScripts 钉住 MCP 映射：只有本地脚本文件进 Roots，纯 URL 的
// 服务器什么都不加；相对脚本按 `--directory` 解析（与生产上 fofa 的
// `uv run --directory E:/ARTEX/mcp/fofa_MCP python fofa.py` 同形）。
func TestDisabledPathSourceMapsMCPScripts(t *testing.T) {
	skillRoot, dataRoot := profilePathTestRoots(t)
	mcpDir := filepath.Join(dataRoot, "mcp", "fofa")
	if err := os.MkdirAll(mcpDir, 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(mcpDir, "server.js")
	if err := os.WriteFile(script, []byte("console.log('fixture')\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)

	args, _ := json.Marshal([]string{script})
	stdioID, err := pg.SaveMCP(&db.MCPServer{Name: "t19-fixture-stdio", Transport: "stdio", Command: "node", Args: args, Enabled: true})
	if err != nil {
		t.Fatalf("SaveMCP(stdio): %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(stdioID) })
	httpID, err := pg.SaveMCP(&db.MCPServer{Name: "t19-fixture-http", Transport: "http", URL: "http://127.0.0.1:1/mcp", Enabled: true})
	if err != nil {
		t.Fatalf("SaveMCP(http): %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(httpID) })

	id := createProfileTask(t, pg, "redteam")
	snap := snapshotWithDisabled(t, "redteam", nil, []string{"t19-fixture-stdio", "t19-fixture-http"})
	if _, err := pg.Exec(`UPDATE tasks SET profile_snapshot=$2::jsonb WHERE id=$1`, id, string(snap)); err != nil {
		t.Fatal(err)
	}

	src := newProfilePathSource(pg, skillRoot, dataRoot)
	paths, err := src.DisabledPaths(taskCtxWithID(id))
	if err != nil {
		t.Fatalf("DisabledPaths: %v", err)
	}
	roots := rootPaths(paths)
	if len(roots) != 1 || !hasPathSuffix(roots, script) {
		t.Fatalf("只该有 stdio 服务器的脚本 %s，got %v", script, roots)
	}
	if paths.Roots[0].Kind != "MCP" || paths.Roots[0].Label != "t19-fixture-stdio" {
		t.Fatalf("MCP 根的 Kind/Label 不对：%+v", paths.Roots[0])
	}

	// 相对脚本 + --directory：脚本写在 Args 里不带目录，只有拼上 --directory 才落到真实文件。
	// 这正是生产上 fofa 的形状（uv run --directory E:/ARTEX/mcp/fofa_MCP python fofa.py）。
	dir := filepath.Join(dataRoot, "mcp", "fofa_MCP")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	relScript := filepath.Join(dir, "fofa.py")
	if err := os.WriteFile(relScript, []byte("print('fixture')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Command 指向一个真实存在的解释器文件（生产上就是 F:/node.js/node.exe）：
	// 它绝不能进 Roots，否则该任务的全部 node 调用都会被误拦。
	interp := filepath.Join(dataRoot, "node.js", "node.exe")
	if err := os.MkdirAll(filepath.Dir(interp), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(interp, []byte("MZ fixture\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	relArgs, _ := json.Marshal([]string{"run", "--directory", dir, "python", "fofa.py"})
	relID, err := pg.SaveMCP(&db.MCPServer{Name: "t19-fixture-rel", Transport: "stdio", Command: interp, Args: relArgs, Enabled: true})
	if err != nil {
		t.Fatalf("SaveMCP(rel): %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(relID) })
	relSnap := snapshotWithDisabled(t, "redteam", nil, []string{"t19-fixture-rel"})
	if _, err := pg.Exec(`UPDATE tasks SET profile_snapshot=$2::jsonb WHERE id=$1`, id, string(relSnap)); err != nil {
		t.Fatal(err)
	}
	paths, err = src.DisabledPaths(taskCtxWithID(id))
	if err != nil {
		t.Fatalf("DisabledPaths(rel): %v", err)
	}
	roots = rootPaths(paths)
	if len(roots) != 1 || !hasPathSuffix(roots, relScript) {
		t.Fatalf("--directory 下的脚本 %s 应进 Roots，got %v", relScript, roots)
	}
	if hasPathSuffix(roots, interp) {
		t.Fatalf("MCP 的 Command（解释器）绝不能进 Roots，否则会误拦该任务的全部解释器调用：%v", roots)
	}
}

// TestDisabledPathSourceFailClosed 钉住失败语义：已挂档位而快照读不到一律报错（guard 会
// 拒绝）；任务行已删且 ctx 无 Runtime 才算「没挂档位」放行。
func TestDisabledPathSourceFailClosed(t *testing.T) {
	skillRoot, dataRoot := profilePathTestRoots(t)
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)
	src := newProfilePathSource(pg, skillRoot, dataRoot)

	t.Run("快照坏了且无 Runtime", func(t *testing.T) {
		id := createProfileTask(t, pg, "redteam")
		if _, err := pg.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		if _, err := src.DisabledPaths(taskCtxWithID(id)); err == nil {
			t.Fatal("已挂档位而快照读不到时必须返回 error")
		}
	})
	t.Run("任务行已删但 ctx 有 Runtime", func(t *testing.T) {
		task, err := pg.CreateTaskWithOptions("t19 deleted", "goal", db.TaskCreateOptions{Profile: "redteam"})
		if err != nil {
			t.Fatal(err)
		}
		id := task.ID
		if err := pg.DeleteTask(id); err != nil {
			t.Fatal(err)
		}
		ctx := taskprofile.WithRuntime(taskCtxWithID(id), redteamRuntimeT(t))
		if _, err := src.DisabledPaths(ctx); err == nil {
			t.Fatal("ErrNoRows 且 ctx 有 Runtime 时必须 fail-closed")
		}
	})
	t.Run("任务行不存在且 ctx 无 Runtime", func(t *testing.T) {
		paths, err := src.DisabledPaths(taskCtxWithID(987654321))
		if err != nil {
			t.Fatalf("没挂过档位的会话不该报错: %v", err)
		}
		if len(paths.Roots) != 0 {
			t.Fatalf("不该有禁用路径，got %v", paths.Roots)
		}
	})
}

// TestDisabledPathSourceMCPListErrorFailsClosed 钉住 ListMCP 失败也必须报错（guard 会拒绝）。
//
// 用第二个连接池做失败源：先建好任务，再关掉那个池。这样 GetTaskProfile 那一步在**主池**
// 上照常成功，只有 ListMCP 落在坏池上——两个失败分支因此能分开断言，任务清理也不受影响。
// 第一段断言 DisabledPaths 端到端报错，第二段直接打 mcpScriptRoots 钉住「就是 ListMCP 的错」。
func TestDisabledPathSourceMCPListErrorFailsClosed(t *testing.T) {
	skillRoot, dataRoot := profilePathTestRoots(t)
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)
	id := createProfileTask(t, pg, "redteam")

	badPool, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("open second pool: %v", err)
	}
	assertIsolatedPostgres(t, badPool)
	src := newProfilePathSource(pg, skillRoot, dataRoot)
	src.pg = badPool
	_ = badPool.Close()

	if _, err := src.DisabledPaths(taskCtxWithID(id)); err == nil {
		t.Fatal("MCP 清单读不到时必须返回 error（fail-closed）")
	}
	if _, err := src.mcpScriptRoots([]string{"fofa"}); err == nil {
		t.Fatal("mcpScriptRoots 必须把 ListMCP 的失败原样报出来")
	}
}

// TestDisabledPathSourceWorkingDirAsCwd 钉住 finding 6 的来源侧：本次 run 的真实 cwd
// （review context 的 WorkingDir，worker 是 tasks/<id>/i<n>）必须单独作为 Cwd 给出，
// 与含各级祖先的 Bases 分开。闸门只拿 Cwd 解析文件类工具的 path 参数，Bases 留给命令文本。
func TestDisabledPathSourceWorkingDirAsCwd(t *testing.T) {
	skillRoot, dataRoot := profilePathTestRoots(t)
	writeSkill(t, skillRoot, "fofa-src")

	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)
	id := createProfileTask(t, pg, "redteam")

	runDir := filepath.Join(dataRoot, "tasks", fmt.Sprint(id), "i3")
	ctx := intercept.WithTaskContext(context.Background(), strconv.FormatInt(id, 10), "", nil)
	ctx = intercept.WithReviewContext(ctx, runDir, intercept.ReviewBackground{})

	paths, err := newProfilePathSource(pg, skillRoot, dataRoot).DisabledPaths(ctx)
	if err != nil {
		t.Fatalf("读取来源: %v", err)
	}
	if got, want := strings.ToLower(filepath.ToSlash(paths.Cwd)), strings.ToLower(filepath.ToSlash(runDir)); got != want {
		t.Fatalf("Cwd = %q，want %q（本次 run 的真实 cwd）", paths.Cwd, runDir)
	}
	// Bases 仍要含任务目录及各级祖先（命令文本靠它们解析深浅不同的相对路径）。
	if !hasPathSuffix(paths.Bases, filepath.Join(dataRoot, "tasks", fmt.Sprint(id))) {
		t.Fatalf("Bases 应含任务目录兜底，got %v", paths.Bases)
	}
	if !hasPathSuffix(paths.Bases, dataRoot) {
		t.Fatalf("Bases 应含任务目录上级，got %v", paths.Bases)
	}

	// 行为侧：path:"." / ".." 按真实 runDir 解析（runDir 不在禁用目录下）必须放行；
	// 显式指到禁用目录的祖先仍要拒。
	g := guard.New()
	g.SetProfilePathSource(newProfilePathSource(pg, skillRoot, dataRoot))
	gate := func(tool, input string) bool {
		b, msg, _ := g.Hooks().PreToolUse(ctx, tool, []byte(input))
		if b && !strings.Contains(msg, "fofa-src") {
			t.Fatalf("%s %s 被拒但理由没点名被禁技能：%q", tool, input, msg)
		}
		return b
	}
	for _, tt := range []struct{ tool, input string }{
		{"Grep", `{"pattern":"TODO","path":"."}`},
		{"Grep", `{"pattern":"TODO","path":".."}`},
		{"Glob", `{"pattern":"*.md","path":"."}`},
		{"LS", `{"path":"."}`},
	} {
		if gate(tt.tool, tt.input) {
			t.Fatalf("%s %s 只是搜自己的当前目录，不该被拦", tt.tool, tt.input)
		}
	}
	if !gate("LS", `{"path":"`+filepath.ToSlash(filepath.Dir(skillRoot))+`"}`) {
		t.Fatal("path 显式指到禁用目录的祖先（技能根目录的上级）应被拦")
	}
	if !gate("LS", `{"path":"`+filepath.ToSlash(skillRoot)+`"}`) {
		t.Fatal("path 显式指到技能根目录应被拦")
	}
}

// TestGuardWiredWithProfilePathSource 是接线用例：taskFromPG 产出的 Guard 装了来源，且
// 对该任务的 Reading 被禁技能目录的调用真的被拒。
func TestGuardWiredWithProfilePathSource(t *testing.T) {
	skillRoot, _ := profilePathTestRoots(t)
	writeSkill(t, skillRoot, "fofa-src")
	m := profileContextTestManager(t)
	task := newProfileContextTask(t, m, nil, "redteam", "standard")
	// 引擎没起，但 taskFromPG 已在 CreateTaskWithOptions 里构造过 Guard。
	live := m.tasks[task.ID]
	if live == nil {
		t.Fatal("Manager 里没有该任务的句柄")
	}
	if !live.Guard.HasProfilePathSource() {
		t.Fatal("taskFromPG 的 Guard 应装上档位路径来源")
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task.ID)
	})
	blockedPath := filepath.Join(skillRoot, "fofa-src", "SKILL.md")
	input, err := json.Marshal(map[string]string{"file_path": blockedPath})
	if err != nil {
		t.Fatal(err)
	}
	ctx := taskCtxWithID(mustParseTaskID(t, task.ID))
	blocked, msg, _ := live.Guard.Hooks().PreToolUse(ctx, "Read", input)
	if !blocked {
		t.Fatalf("读被禁技能目录下的文件应被拦，msg=%q", msg)
	}
	if !strings.Contains(msg, "fofa-src") {
		t.Fatalf("理由应点名被禁技能，got %q", msg)
	}
	audit := live.Guard.Audit()
	if len(audit) == 0 || audit[len(audit)-1].Action != "block" {
		t.Fatalf("拒绝必须留痕，got %+v", audit)
	}
	// 拦截历史里也应有 denied 一条（interceptor 非空）。
	var status string
	if err := m.pg.QueryRow(`SELECT status FROM intercept_pending WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, task.ID).Scan(&status); err != nil {
		t.Fatalf("查拦截历史: %v", err)
	}
	if status != "denied" {
		t.Fatalf("拦截历史 status = %q，want denied", status)
	}
}

// ---- 安全复核修复（任务 15 收尾）：换档重建失败后，路径闸门必须拒绝读被禁技能文件 ----

// TestProfileSwitchRebuildFailurePathGateBlocks 复核问题 3 的闸门侧：库里 general→redteam 换档后
// 快照被写坏、applyProfileRuntimeSwitch 重建失败。此时 worker ctx 派生链上可能还残留 general
// 的旧 Runtime（空禁用表），路径闸门绝不许按它放行 `cat skills/fofa-src/SKILL.md`。
// 期望：来源返回 error（fail-closed）或给出 redteam 的禁用根，guard 一律拒绝；任务同时被暂停。
func TestProfileSwitchRebuildFailurePathGateBlocks(t *testing.T) {
	skillRoot, dataRoot := profilePathTestRoots(t)
	writeSkill(t, skillRoot, "fofa-src")

	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task := newProfileContextTask(t, m, e, "general", "standard")
	if _, err := profileRuntimeForTask(m.pg, task); err != nil {
		t.Fatalf("预热 general 缓存: %v", err)
	}
	_ = e.execContextFor(context.Background(), task.ID)
	e.Run(context.Background(), task)
	e.runtimeMu.Lock()
	loopCtx := e.runtimes[task.ID].ctx
	e.runtimeMu.Unlock()

	id := mustParseTaskID(t, task.ID)
	if _, err := m.pg.Exec(`UPDATE tasks SET profile='redteam', profile_snapshot='{}'::jsonb WHERE id=$1`, id); err != nil {
		t.Fatalf("换档并破坏快照: %v", err)
	}
	s := failOpenServer(m, e)
	s.applyProfileRuntimeSwitch(id)

	// 任务必须已被停掉（主保证）。
	if !e.IsPaused(task.ID) || !e.ProfileStartBlocked(task.ID) {
		t.Fatalf("重建失败后任务未停：paused=%v blocked=%v", e.IsPaused(task.ID), e.ProfileStartBlocked(task.ID))
	}

	// worker 真实派生链：execContextFor(loopCtx) → WithTaskContext，再打 path 闸门。
	execCtx := e.execContextFor(loopCtx, task.ID)
	wctx := intercept.WithTaskContext(execCtx, task.ID, "work#1", nil)
	g := guard.New()
	g.SetProfilePathSource(newProfilePathSource(m.pg, skillRoot, dataRoot))
	input, err := json.Marshal(map[string]string{"file_path": filepath.Join(skillRoot, "fofa-src", "SKILL.md")})
	if err != nil {
		t.Fatal(err)
	}
	blocked, msg, _ := g.Hooks().PreToolUse(wctx, "Read", input)
	if !blocked {
		t.Fatalf("重建失败后读被禁技能文件被放行（旧 general Runtime 的空禁用表被当成 redteam 的清单）：%+v",
			taskprofile.RuntimeFrom(execCtx))
	}
	if !strings.Contains(msg, "fofa-src") && !strings.Contains(msg, "档位") {
		t.Fatalf("拒绝理由应点名被禁技能或档位不可用，got %q", msg)
	}
}

// TestDisabledPathSourceSkillRegistryErrorFailsClosed 钉住 2026-11-29 安全复核的建议：
// 技能登记表读不到时不等于没有被禁的技能。目录型技能一个都映射不出来，若照常返回，
// 红队档对被禁技能的文件保护会静默归零；必须与 MCP 侧同口径返回错误，由闸门拒绝。
func TestDisabledPathSourceSkillRegistryErrorFailsClosed(t *testing.T) {
	// 技能根目录的位置上放一个普通文件：os.Stat 成功、LoadDir 必然失败。
	notDir := filepath.Join(t.TempDir(), "skills")
	if err := os.WriteFile(notDir, []byte("not a directory"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := &profilePathSource{skillRoot: notDir}
	roots, err := src.skillRoots([]string{"fofa-src"})
	if err == nil {
		t.Fatalf("技能登记表读不到时必须返回 error（fail-closed），got roots=%v", roots)
	}
	// 没有被禁技能、或没配技能根目录时不需要读登记表，照常返回空。
	if roots, err := (&profilePathSource{skillRoot: notDir}).skillRoots(nil); err != nil || len(roots) != 0 {
		t.Fatalf("没有被禁技能时不应读登记表：roots=%v err=%v", roots, err)
	}
	if roots, err := (&profilePathSource{}).skillRoots([]string{"fofa-src"}); err != nil || len(roots) != 0 {
		t.Fatalf("没配技能根目录时不应读登记表：roots=%v err=%v", roots, err)
	}
}
