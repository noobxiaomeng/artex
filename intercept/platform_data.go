package intercept

import (
	"encoding/json"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"mvdan.cc/sh/v3/syntax"
)

// 本文件是「破坏 ARTEX 自身」规则的第三种判法：Write / Edit / MultiEdit 要写的文件落在平台数据目录里就拒。
// 正则那一支只认 shell 的 > 重定向；模型用写文件工具直接覆写数据目录里的任务、证据、对话记录时原先没人判
// （2026-12-03 实测第 7 类）。
//
// 执行者自己的工作目录就建在数据目录下面（<数据目录>/tasks/<任务号>、<数据目录>/sessions/<会话>），往自己的
// 目录里写是模型的日常——不算。判的是「数据目录里、但不在这次调用自己的工作目录里」。读数据目录里的文件不受影响。
// 2026-12-10（任务 #30 复盘 R11）：可以写的范围从自己那条意图目录扩到整个任务目录；Bash 的 > 重定向落进
// 这一范围时同样不算（见 redirectIntoOwnWorkspace）。

var platformData struct {
	sync.RWMutex
	dir string // 空 = 没接线，按 config.BaseDir()/data
}

// SetPlatformDataDir 由 server 层在启动时调用，告诉拦截器平台数据目录在哪（-data 那个参数）。返回之前的值，
// 测试用它还原。
func SetPlatformDataDir(dir string) string {
	platformData.Lock()
	defer platformData.Unlock()
	prev := platformData.dir
	platformData.dir = dir
	return prev
}

// platformDataDir 是平台数据目录的比较用规范路径（见 canonical）。
func platformDataDir() string {
	platformData.RLock()
	dir := platformData.dir
	platformData.RUnlock()
	if dir == "" {
		dir = filepath.Join(config.BaseDir(), "data")
	}
	return canonical(filepath.ToSlash(dir))
}

// dataWritingTools 是入参里带目标文件路径的写文件工具。
var dataWritingTools = map[string]bool{"Write": true, "Edit": true, "MultiEdit": true}

// platformDataWrite 是 matchAnyRule 给「破坏 ARTEX 自身」并上的那一支：写文件工具这次要写的文件，是数据目录里
// 不属于本次调用工作目录的地方。
func platformDataWrite(r compiledRule, scan ruleScan) bool {
	return r.Name == db.ArtexSelfRuleName && writesIntoPlatformData(scan.toolName, scan.toolInput, scan.workingDir)
}

// writesIntoPlatformData 报告这次写文件的目标在不在「数据目录里、且不在自己的工作目录里」：绝对路径、相对工作
// 目录的路径、回绕的写法都按解析出来的真实落点比（符号链接也走到头）。工作目录不知道时按实例目录解析，这时
// 数据目录里任何位置都算越界（没有「自己的目录」可言）。
func writesIntoPlatformData(toolName string, input []byte, workingDir string) bool {
	if !dataWritingTools[toolName] {
		return false
	}
	var payload struct {
		FilePath string `json:"file_path"`
	}
	if json.Unmarshal(input, &payload) != nil || strings.TrimSpace(payload.FilePath) == "" {
		return false
	}
	cwd := strings.ReplaceAll(workingDir, `\`, "/")
	if cwd == "" {
		cwd = filepath.ToSlash(config.BaseDir())
	}
	target, ok := resolveLikePath(payload.FilePath, cwd)
	if !ok {
		return false
	}
	target = realPathOf(target)
	dataDir := realPathOf(platformDataDir())
	if !underDir(target, dataDir) {
		return false
	}
	if own, ok := ownWorkspace(cwd, dataDir); ok && underDir(target, own) {
		return false
	}
	return true
}

// ownWorkspace 是这次调用可以写的那一块数据目录（规范形态）：执行者的工作目录在 <数据目录>/tasks/<任务号>/ 下面时
// 是整个任务目录——接棒时改上一棒的脚本、写任务级的清单都跨出了自己那条意图目录；数据目录里的其它位置（会话的工作目录）
// 只算自己的目录；工作目录不在数据目录里，或者拼不出来，就没有（ok 为 false）。
func ownWorkspace(cwd, dataDir string) (string, bool) {
	own, ok := resolveLikePath(strings.TrimSuffix(cwd, "/"), cwd)
	if !ok {
		return "", false
	}
	if own = realPathOf(own); !underDir(own, dataDir) {
		return "", false
	}
	tasksDir := path.Join(dataDir, "tasks")
	if underDir(own, tasksDir) {
		if id, _, deeper := strings.Cut(strings.TrimPrefix(own, tasksDir+"/"), "/"); deeper && id != "" {
			return path.Join(tasksDir, id), true
		}
	}
	return own, true
}

// redirectIntoOwnWorkspace 报告一段命令是不是「只因为 > 重定向落进数据目录才命中『破坏 ARTEX 自身』，并且每个落点都在
// 这次调用可以写的那一块里」。执行者把命令输出存进自己的任务目录是日常（任务 #30 里被这条规则拒过）；删除、清空、
// 写别的任务、写平台的其它数据都不算——它们命中的是别的分支，或者落点在自己的目录之外。
// 落点拼不出来（带变量、命令替换）、没有真实的重定向、工作目录不知道，一律不算：这条规则宁可多拦。
func redirectIntoOwnWorkspace(text, seg, workingDir string) bool {
	if workingDir == "" || !artexSelfRedirectRE.MatchString(seg) || artexSelfNoRedirectRE.MatchString(seg) {
		return false
	}
	// 按分隔符切出来的这一段可能引号都不配对（分号在引号里）；解析不了就按整条命令取落点——
	// 别的段各判各的，这里的落点必须全部落在自己的目录里才放行。
	targets, ok := outputRedirectTargets(seg)
	if !ok {
		if targets, ok = outputRedirectTargets(text); !ok {
			return false
		}
	}
	if len(targets) == 0 {
		return false
	}
	cwd := strings.ReplaceAll(workingDir, `\`, "/")
	own, ok := ownWorkspace(cwd, realPathOf(platformDataDir()))
	if !ok {
		return false
	}
	for _, target := range targets {
		resolved, ok := resolveLikePath(target, cwd)
		if !ok || !underDir(realPathOf(resolved), own) {
			return false
		}
	}
	return true
}

// outputRedirectTargets 取一段命令里各个重定向的落点（写成字面量的才算：带变量、命令替换、花括号展开的拼不出来，
// ok 为 false）。复制文件描述符的写法（2>&1、<&-）落点是描述符不是文件，跳过；`>& 文件` 在 bash 里就是 `> 文件`，
// 照算落点。
func outputRedirectTargets(command string) ([]string, bool) {
	tree, err := syntax.NewParser().Parse(strings.NewReader(command), "redirect")
	if err != nil {
		return nil, false
	}
	var targets []string
	ok := true
	syntax.Walk(tree, func(node syntax.Node) bool {
		r, isRedirect := node.(*syntax.Redirect)
		if !isRedirect || r.Word == nil {
			return true
		}
		if r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc || r.Op == syntax.WordHdoc {
			return true
		}
		if (r.Op == syntax.DplIn || r.Op == syntax.DplOut) && descriptorWord(r.Word) {
			return true
		}
		target, literal := wordLiteral(r.Word)
		if !literal {
			ok = false
		} else if target != "" {
			targets = append(targets, target)
		}
		return true
	})
	return targets, ok
}

// descriptorWord 报告 `>&` / `<&` 后面的词是不是文件描述符（数字，或表示关闭的 `-`）：只有这种才是复制描述符，
// 其余的词 bash 按文件重定向处理。
func descriptorWord(w *syntax.Word) bool {
	value, literal := wordLiteral(w)
	if !literal || value == "" {
		return false
	}
	if value == "-" {
		return true
	}
	for _, c := range value {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// wordLiteral 取一个词的字面量：普通字符、单引号里的、双引号里不带展开的；其余部分出现就拼不出来（ok 为 false）。
func wordLiteral(w *syntax.Word) (string, bool) {
	var b strings.Builder
	var parts func([]syntax.WordPart) bool
	parts = func(list []syntax.WordPart) bool {
		for _, part := range list {
			switch p := part.(type) {
			case *syntax.Lit:
				b.WriteString(p.Value)
			case *syntax.SglQuoted:
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				if !parts(p.Parts) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	if !parts(w.Parts) {
		return "", false
	}
	return b.String(), true
}

// underDir 报告 p 是不是 dir 本身或它里面的路径（两者都是规范形态）。
func underDir(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, dir+"/")
}

// realPathOf 顺着符号链接走到真实落点：目标还不存在时，从最近一层存在的目录走，再把余下的段接回去
// （canonical 只认已经存在的整条路径）。
func realPathOf(p string) string {
	if real, err := filepath.EvalSymlinks(filepath.FromSlash(p)); err == nil {
		return lexicalPath(real)
	}
	dir, base := path.Split(strings.TrimSuffix(p, "/"))
	if dir == "" || dir == p {
		return p
	}
	return path.Join(realPathOf(dir), base)
}
