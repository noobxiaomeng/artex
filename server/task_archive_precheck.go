package server

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// 归档预检：在把任务目录 rename 进 staging 之前，先扫一遍潜在的「不可移动」条目。
//
// 背景：Windows 上 os.Rename 要求整个目录树没有卡住的条目，但 Go 只返回一个
// "Access is denied"，运维看不出到底是保留名还是被占用。实际踩过的坑：
//   - agent 误用 `> nul` 在任务目录里创建了名为 nul 的真实文件 —— nul 是 Windows
//     保留设备名，Win32 层无法访问，直接导致整个任务目录永久无法 rename；
//   - 后台 http.server 把日志重定向到任务目录里的文件，进程不退出就一直持有句柄。
//
// 这里做四件事：
//  1. 扫描 Windows 保留设备名（nul/con/aux/prn/com1-9/lpt1-9，含带扩展名的变体）——仅 Windows
//  2. 试开每个普通文件，判断是否仍被其它进程独占（非普通文件——FIFO / socket / 设备——跳过，
//     打包那一步本来就不收它们，且 POSIX 上打开无写端的 FIFO 会永久阻塞）
//  3. 检查符号链接/联接点（rename 会连带搬走，但打包时会读到目标内容，语义混乱）
//  4. 估归档盘的剩余空间够不够放下压缩包（precheckArchiveSpace，在文件清单定下来之后调）
//
// 预检失败给出可操作的中文提示，而不是让用户面对 "Access is denied" 猜谜。

// windowsReservedNames 是 Win32 设备名，不区分大小写，且对 "name.ext" 形式同样生效
// （例如 nul.txt 也会被解析成设备）。
var windowsReservedNames = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true,
	"com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true,
	"lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

// isWindowsReservedName 判断文件名是否撞上保留设备名。
// Win32 的判定规则：取第一个 '.' 之前的部分，去尾部空格，不区分大小写。
func isWindowsReservedName(name string) bool {
	base := name
	if i := strings.IndexByte(base, '.'); i > 0 {
		base = base[:i]
	}
	base = strings.TrimRight(base, " ")
	return windowsReservedNames[strings.ToLower(base)]
}

// archivePrecheckIssue 描述一个会阻塞归档的条目。
type archivePrecheckIssue struct {
	Path   string // 相对任务根或绝对路径
	Kind   string // reserved-name | locked | symlink
	Detail string
}

func (i archivePrecheckIssue) String() string {
	return fmt.Sprintf("%s（%s）：%s", i.Kind, i.Path, i.Detail)
}

// precheckArchiveTree 扫描一个目录树，返回所有阻塞归档的问题。
// 返回空切片表示可以做 rename。
func precheckArchiveTree(root string) []archivePrecheckIssue {
	return precheckArchiveTreeFor(root, runtime.GOOS)
}

// precheckArchiveTreeFor 是 precheckArchiveTree 的平台显式版本：Windows 专有的判据
// （保留设备名）只在 goos == "windows" 时生效。Linux 上 con / nul 之类就是普通文件，
// rename 完全没问题，套 Windows 语义会把归档误判成阻塞（VPS 部署就是 Linux）。
func precheckArchiveTreeFor(root, goos string) []archivePrecheckIssue {
	var issues []archivePrecheckIssue
	if _, err := os.Lstat(root); err != nil {
		return issues // 目录不存在，交给上层按"无需归档"处理
	}

	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			// 连遍历都失败（权限等），本身就是阻塞项
			issues = append(issues, archivePrecheckIssue{
				Path: path, Kind: "locked", Detail: "无法遍历：" + err.Error(),
			})
			return nil
		}
		rel := path
		if r, rerr := filepath.Rel(root, path); rerr == nil {
			rel = r
		}

		// 1) 保留设备名（仅 Windows：Win32 层无法访问这些名字，目录整个 rename 不了）
		if goos == "windows" && isWindowsReservedName(d.Name()) {
			issues = append(issues, archivePrecheckIssue{
				Path: rel, Kind: "reserved-name",
				Detail: "Windows 保留设备名，Win32 无法访问，会导致整个目录无法 rename；" +
					"请在任务目录里用 Git Bash 执行 rm -f -- \"./" + d.Name() + "\" 删除",
			})
			// 保留名本身无法 Open，跳过后续检查
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		// 2) 符号链接 / 联接点：不阻塞归档。打包那一步（writeTaskArchivePackage）本来
		// 就跳过非普通文件，rename 也能连带搬走，预检整包拒绝只是让归档白白失败。
		// 只留一条日志提醒。
		if d.Type()&os.ModeSymlink != 0 {
			log.Printf("[task-archive] 预检提示：任务目录里有符号链接 %s（打包时跳过，不影响其它文件）", rel)
			return nil
		}

		// FIFO / socket / 设备等非普通文件不进入归档：Linux 上打开无写端的 FIFO
		// 会永久阻塞，必须在 fileIsExclusivelyHeld 的 os.Open 之前跳过。
		if !d.IsDir() && !d.Type().IsRegular() {
			log.Printf("[task-archive] 预检跳过非普通文件（打包时跳过）：%s", rel)
			return nil
		}

		// 3) 被其它进程独占
		//
		// 判定方式必须用「只读打开 + 独占共享」：os.O_RDWR 会把只读属性文件误判成
		// 占用（git 的 .git/objects 天生是 ReadOnly，实测只读文件完全不影响 rename，
		// 用 O_RDWR 会让每个 git 工作区都报一片假 locked）。
		if !d.IsDir() {
			if locked, detail := fileIsExclusivelyHeld(path); locked {
				issues = append(issues, archivePrecheckIssue{
					Path: rel, Kind: "locked", Detail: detail,
				})
			}
		}
		return nil
	})

	return issues
}

// formatArchivePrecheckError 把问题列表压成一条给用户看的错误信息。
// 最多列前 5 条，其余折叠成数量，避免刷屏。
func formatArchivePrecheckError(issues []archivePrecheckIssue) error {
	if len(issues) == 0 {
		return nil
	}
	const maxShow = 5
	var b strings.Builder
	b.WriteString("任务目录无法归档，请先处理下列条目：")
	for i, it := range issues {
		if i >= maxShow {
			b.WriteString(fmt.Sprintf("\n  …还有 %d 项未列出", len(issues)-maxShow))
			break
		}
		b.WriteString("\n  - ")
		b.WriteString(it.String())
	}
	return fmt.Errorf("%s", b.String())
}

// archiveSpaceMargin 是估空间时留的余量：日志、索引、别的任务还在往这块盘上写。
const archiveSpaceMargin uint64 = 64 << 20

// precheckArchiveSpace 估一下归档够不够地方。打包出来的压缩包落在归档目录所在的盘上，最坏情况（内容压不动——
// 截图、录像一类）体积不超过原图；盘上剩余空间连原图加余量都放不下就别开始——挪到一半才发现盘满，收拾起来麻烦。
// 取不到剩余空间就不拦：真写不下时打包那一步会报「磁盘已满」，本来就看得懂。
func precheckArchiveSpace(archiveRoot string, targets []archiveFileMove) []archivePrecheckIssue {
	free, ok := fsFreeBytesOfNearest(archiveRoot)
	if !ok {
		return nil
	}
	var payload uint64
	for _, target := range targets {
		payload += treeSizeBytes(target.Source)
	}
	return archiveSpaceIssues(archiveRoot, payload, free)
}

// archiveSpaceIssues 是估空间的判据：剩余 < 原图 + 余量就报一条。写成「剩余够不够原图、再够不够余量」两步，
// 是为了原图大得离谱时不让加法溢出成「够用」。
func archiveSpaceIssues(archiveRoot string, payload, free uint64) []archivePrecheckIssue {
	if free >= payload && free-payload >= archiveSpaceMargin {
		return nil
	}
	need := payload
	if need <= ^uint64(0)-archiveSpaceMargin {
		need += archiveSpaceMargin
	} else {
		need = ^uint64(0)
	}
	return []archivePrecheckIssue{{
		Path: archiveRoot, Kind: "no-space",
		Detail: fmt.Sprintf("这块盘剩余 %s，归档要在这里再放下最大约 %s 的压缩包（原图 %s + 余量 %s；按最坏情况估，实际通常小得多）；"+
			"请先清理这块盘的空间再归档",
			humanBytes(archiveClampBytes(free)), humanBytes(archiveClampBytes(need)),
			humanBytes(archiveClampBytes(payload)), humanBytes(archiveClampBytes(archiveSpaceMargin))),
	}}
}

// archiveClampBytes 把字节数转成 humanBytes 要的 int64，超过上限的按上限显示。
func archiveClampBytes(n uint64) int64 {
	const maxInt64 = uint64(1)<<63 - 1
	if n > maxInt64 {
		n = maxInt64
	}
	return int64(n)
}

// treeSizeBytes 是一个文件或目录树里普通文件的总字节数；符号链接、读不到的条目不计。
func treeSizeBytes(path string) uint64 {
	var total uint64
	_ = filepath.WalkDir(path, func(_ string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		if size := info.Size(); size > 0 {
			total += uint64(size)
		}
		return nil
	})
	return total
}

// fsFreeBytesOfNearest 取 path 所在盘的剩余空间；path 还不存在就往上找最近一个存在的目录
// （归档目录第一次用之前还没有）。
func fsFreeBytesOfNearest(path string) (uint64, bool) {
	for {
		if free, err := fsFreeBytes(path); err == nil {
			return free, true
		}
		parent := filepath.Dir(path)
		if parent == path {
			return 0, false
		}
		path = parent
	}
}
