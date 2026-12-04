package intercept

import (
	"encoding/json"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// 本文件是「破坏 ARTEX 自身」规则的第三种判法：Write / Edit / MultiEdit 要写的文件落在平台数据目录里就拒。
// 正则那一支只认 shell 的 > 重定向；模型用写文件工具直接覆写数据目录里的任务、证据、对话记录时原先没人判
// （2026-12-03 实测第 7 类）。
//
// 执行者自己的工作目录就建在数据目录下面（<数据目录>/tasks/<任务号>、<数据目录>/sessions/<会话>），往自己的
// 目录里写是模型的日常——不算。判的是「数据目录里、但不在这次调用自己的工作目录里」。读数据目录里的文件不受影响。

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
	if own, ok := resolveLikePath(strings.TrimSuffix(cwd, "/"), cwd); ok {
		if own = realPathOf(own); underDir(own, dataDir) && underDir(target, own) {
			return false
		}
	}
	return true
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
