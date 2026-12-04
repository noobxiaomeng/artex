package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/taskprofile"
	"github.com/Autumn-27/norma/skill"
)

// 档位禁用项的磁盘路径来源（任务 19 的 server 侧装配）。把「当前档位禁用的技能名、MCP 名」
// 换成磁盘上的绝对路径，交给 guard 的路径闸门。
//
// 真值来源是 DB 当前快照（契约裁定 2）：每次调用都 GetTaskProfile 一次，不缓存、不加基于
// ctx 的短路，与任务 12 的范围闸门同口径。ctx 上的 Runtime 只用来判「这个任务挂没挂档位」
// ——它是启动或上一次 execContextFor 的快照，运行中换档不会改它，拿它当判定依据会让
// 「中途收紧档位」本次运行不生效。

// 技能根目录与数据目录是包级值：taskFromPG 是包级函数，拿不到 Server 上的字段，而
// Manager 也没有 skillDir（server/manager.go:272-306）。Server.New 在 NewManager 之后、
// 任何任务启动之前注入，时序安全。
var (
	profileRootsMu    sync.RWMutex
	profileRootsSkill string
	profileRootsData  string
)

// setProfilePathRoots 由 Server.New 注入两个根目录（技能根、数据目录）。
func setProfilePathRoots(skillRoot, dataDir string) {
	profileRootsMu.Lock()
	profileRootsSkill, profileRootsData = skillRoot, dataDir
	profileRootsMu.Unlock()
}

// profileSkillRoot 返回技能根目录；没注入时为空串（来源会跳过技能映射，不会拦错路径）。
func profileSkillRoot() string {
	profileRootsMu.RLock()
	defer profileRootsMu.RUnlock()
	return profileRootsSkill
}

// profileDataRoot 返回数据目录；没注入时为空串。
func profileDataRoot() string {
	profileRootsMu.RLock()
	defer profileRootsMu.RUnlock()
	return profileRootsData
}

// newProfilePathSource 构造真实来源。pg==nil 时只能在「没挂档位」的调用上返回空
// （挂了档位的任务必然有库可读，生产路径不会传 nil）。
func newProfilePathSource(pg *pgdb.DB, skillRoot, dataDir string) *profilePathSource {
	return &profilePathSource{pg: pg, skillRoot: skillRoot, dataDir: dataDir}
}

type profilePathSource struct {
	pg        *pgdb.DB
	skillRoot string
	dataDir   string
}

// DisabledPaths 实现 guard.ProfilePathSource。
func (s *profilePathSource) DisabledPaths(ctx context.Context) (guard.ProfilePaths, error) {
	taskID := intercept.TaskIDFromContext(ctx)
	pr := taskprofile.RuntimeFrom(ctx)
	// 既没有任务 ID 也没有 Runtime：不属于任何任务的会话（chat、老路径、从没挂过档位的
	// 老任务）。不读库、不读盘，行为与改前逐字节一致。
	if taskID == 0 && pr == nil {
		return guard.ProfilePaths{}, nil
	}
	if s.pg == nil {
		return guard.ProfilePaths{}, nil
	}

	tp, err := s.pg.GetTaskProfile(taskID)
	if err != nil {
		// 任务行已消失（归档收尾期的零星调用）且 ctx 上也没有 Runtime：本就没挂过档位，放行。
		// 其余一律返回错误，调用方按拒绝处理（fail-closed，与范围闸门的 R6 同口径）。
		if errors.Is(err, sql.ErrNoRows) && pr == nil {
			return guard.ProfilePaths{}, nil
		}
		return guard.ProfilePaths{}, fmt.Errorf("读取任务 %d 的当前档位: %w", taskID, err)
	}
	if tp == nil || tp.Key == "" {
		return guard.ProfilePaths{}, nil // 老任务：没有禁用项
	}
	// 已挂档位而定义取不到：与范围闸门同口径 fail-closed，不许静默按「没有禁用项」放行。
	if tp.Definition == nil {
		return guard.ProfilePaths{}, fmt.Errorf("档位 %q 的快照没有可用定义", tp.Key)
	}

	disabledSkills := tp.Definition.Tools.DisabledSkills
	disabledMCP := tp.Definition.Tools.DisabledMCP
	if len(disabledSkills) == 0 && len(disabledMCP) == 0 {
		// 禁用表为空（SRC 档）：读过库确认了就到此为止，不读盘、也不解析基准目录。
		// 这一档是每次工具调用都会走的热路径，多算一次基准目录没有任何用处（闸门按
		// Roots 为空直接放行）。通用档从 2026-12-04 起禁了 clown-src，走下面的全流程。
		return guard.ProfilePaths{Profile: tp.Key}, nil
	}

	skillRoots, err := s.skillRoots(disabledSkills)
	if err != nil {
		return guard.ProfilePaths{}, err
	}
	roots := append([]guard.ProfilePathRoot(nil), skillRoots...)
	mcpRoots, err := s.mcpScriptRoots(disabledMCP)
	if err != nil {
		return guard.ProfilePaths{}, err
	}
	roots = append(roots, mcpRoots...)
	bases, cwd := s.pathBases(ctx, taskID)
	return guard.ProfilePaths{Profile: tp.Key, Roots: roots, Bases: bases, Cwd: cwd}, nil
}

// pathBases 给相对路径用的基准目录，另返回本次 run 的真实 cwd。
//
// cwd 单独给：worker 是 <数据目录>/tasks/<id>/i<n>、planner 是 <数据目录>/tasks/<id>
// （intercept.BuildReviewInput 的 WorkingDir），文件类工具的 path 只按这一层解析
// （.custom/norma/tool/search.go:204-211、ls.go:42-48）。bases 里另含任务目录的各上级
// 兜底，只给命令文本用——命令里的相对路径深浅都有可能，而把祖先目录交给文件类工具会把
// `path:"."` 解析成 E:\ARTEX 再误判成「要搜禁用目录的祖先」。
func (s *profilePathSource) pathBases(ctx context.Context, taskID int64) (bases []string, cwd string) {
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		key := strings.ToLower(filepath.Clean(p))
		if seen[key] {
			return
		}
		seen[key] = true
		bases = append(bases, p)
	}
	// 空工具名 + 空入参：只要 WorkingDir，不触发它顺带做的脚本捕获（带真实入参它会读盘）。
	if in, err := intercept.BuildReviewInput(ctx, "", json.RawMessage(`{}`)); err == nil {
		cwd = strings.TrimSpace(in.WorkingDir)
		add(cwd)
	}
	if s.dataDir == "" {
		return bases, cwd
	}
	taskDir := filepath.Join(s.dataDir, "tasks", fmt.Sprint(taskID))
	// 任务目录及每一级上级，一直到盘根：深一层浅一层的相对路径都能解析到。
	for dir := taskDir; ; {
		add(dir)
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return bases, cwd
}

// skillRoots 把技能名映射成磁盘路径。
//
// 匹配键是 filepath.Base(s.Dir)（与装配期可见性的键一致）。技能不一定是技能根目录的直接
// 子目录，所以按登记表找，不拼路径猜。平铺的 *.md 技能在登记表里的 Dir 是技能根目录本身，
// Base 对不上名字，改看 <技能根目录>/<名字>.md。找不到的名字在磁盘上没有可保护的路径，
// 跳过、不算错误。任何情况下都不把技能根目录本身加进去——那等于拦掉全部技能。
//
// 技能登记表读不到时返回错误：目录型技能一个都映射不出来，照常返回等于让红队档对被禁
// 技能的文件保护静默归零。与 mcpScriptRoots 同口径，由闸门 fail-closed 拒绝；读取失败
// 不进缓存，目录恢复可读后自动恢复。
func (s *profilePathSource) skillRoots(names []string) ([]guard.ProfilePathRoot, error) {
	if len(names) == 0 || s.skillRoot == "" {
		return nil, nil
	}
	reg, err := cachedSkillRegistry(s.skillRoot)
	if err != nil {
		return nil, fmt.Errorf("读取技能登记表 %s: %w", s.skillRoot, err)
	}
	rootClean := strings.ToLower(filepath.Clean(s.skillRoot))
	var out []guard.ProfilePathRoot
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		found := false
		if reg != nil {
			for _, sk := range reg.List() {
				if sk.Dir == "" || !strings.EqualFold(filepath.Base(sk.Dir), name) {
					continue
				}
				if strings.ToLower(filepath.Clean(sk.Dir)) == rootClean {
					continue // 平铺技能：Dir 是根目录本身，不能把根加进 Roots
				}
				out = append(out, guard.ProfilePathRoot{Path: sk.Dir, Label: name, Kind: "技能"})
				found = true
			}
		}
		if found {
			continue
		}
		flat := filepath.Join(s.skillRoot, name+".md")
		if fi, err := os.Stat(flat); err == nil && fi.Mode().IsRegular() {
			out = append(out, guard.ProfilePathRoot{Path: flat, Label: name, Kind: "技能"})
		}
	}
	return out, nil
}

// mcpScriptRoots 把 MCP 名映射成它的本地脚本文件。只有 URL 的服务器（http/sse）没有本地
// 脚本，什么都不加。ListMCP 出错必须返回错误——读不到清单不等于没有被禁项。
//
// 只认 Args 里的脚本，**不认 Command**：Command 是解释器（node / uv / python），生产上
// 就是 `F:/node.js/node.exe`、`C:/…/uv.exe`。把它当禁用根会拦掉该任务的全部 node/uv 调用
// ——那是误伤，不是保护。脚本本身总有落点，见 scriptArgs。
func (s *profilePathSource) mcpScriptRoots(names []string) ([]guard.ProfilePathRoot, error) {
	if len(names) == 0 || s.pg == nil {
		return nil, nil
	}
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[strings.TrimSpace(n)] = true
	}
	servers, err := s.pg.ListMCP()
	if err != nil {
		return nil, fmt.Errorf("读取 MCP 服务器清单: %w", err)
	}
	hostRoot := profileHostRoot()
	var out []guard.ProfilePathRoot
	seen := map[string]bool{}
	for _, m := range servers {
		if m == nil || !want[m.Name] {
			continue
		}
		for _, path := range scriptArgs(mcpArgs(m.Args), hostRoot) {
			key := strings.ToLower(filepath.Clean(path))
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, guard.ProfilePathRoot{Path: path, Label: m.Name, Kind: "MCP"})
		}
	}
	return out, nil
}

// scriptArgs 从 MCP 参数里挑出本地脚本文件。相对值先拼宿主根目录，再拼参数自带的工作目录
// 选项（`uv run --directory E:/… python fofa.py` 里真正的脚本落在 --directory 下）。
// 解释器名（node/python/uv…）按文件存在性判不过，自然被跳过。
func scriptArgs(args []string, hostRoot string) []string {
	bases := append([]string{hostRoot}, directoryArgs(args)...)
	var out []string
	for _, cand := range args {
		if strings.HasPrefix(cand, "-") {
			continue
		}
		for _, base := range bases {
			if path := localScriptPath(cand, base); path != "" {
				out = append(out, path)
				break
			}
		}
	}
	return out
}

// directoryArgs 取 MCP 参数里的工作目录选项（`--directory X` / `--directory=X` / `-C X`）：
// 它们决定脚本的相对路径从哪里算。
func directoryArgs(args []string) []string {
	var out []string
	for i, a := range args {
		switch {
		case a == "--directory" || a == "-C":
			if i+1 < len(args) {
				out = append(out, args[i+1])
			}
		case strings.HasPrefix(a, "--directory="):
			out = append(out, strings.TrimPrefix(a, "--directory="))
		case strings.HasPrefix(a, "-C="):
			out = append(out, strings.TrimPrefix(a, "-C="))
		}
	}
	return out
}

// mcpArgs 解 mcp_servers.args（JSON 数组）。万一存成了一整个字符串，按一个元素处理。
func mcpArgs(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil && strings.TrimSpace(single) != "" {
		return []string{single}
	}
	return nil
}

// localScriptPath 判断一个 Command/Args 值是不是本地脚本文件，是则返回其原生路径。
// 绝对值直接查；相对值拼上 base（宿主根目录，或 MCP 参数里的 --directory）再查——
// MCP 的 Command 可能是 `node`、Args 里是 `mcp/fofa/server.js`。Git Bash 的 /e/… 写法
// 经 guard.NormalizePath 换成盘符形状后再试一次。
func localScriptPath(cand, base string) string {
	cand = strings.TrimSpace(cand)
	if cand == "" {
		return ""
	}
	cand = strings.Trim(cand, `"'`)
	norm := guard.NormalizePath(cand)
	checks := []string{filepath.FromSlash(cand)}
	if norm != "" {
		checks = append(checks, filepath.FromSlash(norm))
	} else if base != "" {
		checks = append(checks, filepath.Join(base, cand))
	}
	for _, p := range checks {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// profileHostRoot 返回宿主根目录（可执行文件所在目录），取不到退进程工作目录。
func profileHostRoot() string {
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		return filepath.Dir(exe)
	}
	if wd, err := os.Getwd(); err == nil {
		return wd
	}
	return ""
}

// 技能登记表的进程内缓存。只按技能根目录的修改时间失效：增删技能目录会改动它的 mtime，
// 而 SKILL.md 的内容改动不影响这里用到的字段（Dir/Name）。比「每 60 秒重读」更准，也比
// 「每次工具调用都 LoadDir」省——只有非空禁用表的档位（通用、红队）才会走到这里。
var (
	skillCacheMu   sync.Mutex
	skillCacheRoot string
	skillCacheMod  int64
	skillCacheReg  *skill.Registry
)

func cachedSkillRegistry(root string) (*skill.Registry, error) {
	fi, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	mod := fi.ModTime().UnixNano()
	key := strings.ToLower(filepath.Clean(root))
	skillCacheMu.Lock()
	defer skillCacheMu.Unlock()
	if skillCacheReg != nil && skillCacheRoot == key && skillCacheMod == mod {
		return skillCacheReg, nil
	}
	reg, err := skill.LoadDir(root)
	if err != nil {
		return nil, err
	}
	skillCacheRoot, skillCacheMod, skillCacheReg = key, mod, reg
	return reg, nil
}
