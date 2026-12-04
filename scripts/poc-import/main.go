// poc-import 把导入根目录里的 PoC 素材批量导入共享 PoC 库（运维工具）。
//
// 解析与入库走的是界面「目录导入」同一条路径：poc.ParseDirFile → db.UpsertParsed，模板身份是 <来源>:<id>，
// 重复导入更新同一条（人工做的停用 / 已验证 / 改类别保留）；隐藏文件、二进制扩展名、空文件与版本库
// 内部目录不进去（poc.SkipDir / poc.BinaryExt），读目录与读文件一律经过以根目录为界的 os.Root（整次导入
// 只开一次）。走目录与统计两边各自实现，有一处口径不同：这里的 scanned 把跳过的文件也算进去，界面导入的
// scanned 不算。
//
// 默认只看计划：走目录、逐份解析、统计条数与格式 / 类别 / 严重度分布、列出解析失败的文件，不写库、
// 也不连库；-apply 才连库入库。入库那一步连库走的是实例同一套 db.Open，会顺带执行与实例启动相同的
// 幂等 schema 迁移与内置数据种子，所以须在实例停止后执行（与 task-profile-refresh 相同）——要和换 exe
// 放在同一个部署窗口。
//
// 用法（在仓库根目录；连接串取环境变量 ARTEX_PG_DSN 或 config.json，不打印；运维工作区的包装脚本
// scripts/poc-import-run.py 会代劳）：
//
//	GOFLAGS=-mod=readonly go run ./scripts/poc-import                       # 只看计划：导入根目录下全部
//	GOFLAGS=-mod=readonly go run ./scripts/poc-import -dir nuclei           # 只看一个子目录
//	GOFLAGS=-mod=readonly go run ./scripts/poc-import -apply -dir nuclei    # 入库（实例停止后）
//
// 结果是一份 JSON（标准输出）：解析了多少文件、多少条目、新增 / 更新多少、格式 / 类别 / 严重度分布、
// 跳过的计数、解析失败清单（最多 -failures 条）。日志走标准错误。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/poc"
)

const (
	// defaultMaxFiles 与界面目录导入的上限一致（server/poc_import.go 的 pocImportMaxFiles）。
	defaultMaxFiles = 20000
	// defaultMaxFailures 是失败清单最多列多少条（计数不受影响）。
	defaultMaxFailures = 50
	// maxMaxFiles / maxMaxFailures 是两个参数的上限：再大的值只可能是手误（多敲了几位），照做只会把机器
	// 拖死、把结果 JSON 撑爆。
	maxMaxFiles    = 1_000_000
	maxMaxFailures = 10_000
)

// options 是一次导入的参数。root 是导入根目录，dir 是它下面的子目录（空 = 全部）。
type options struct {
	apply       bool
	root, dir   string
	maxFiles    int
	maxFailures int
}

// fileResult 是一个文件的结果：解析失败或部分条目入库失败时带着错误文案。
type fileResult struct {
	File     string `json:"file"`
	Format   string `json:"format,omitempty"`
	Entries  int    `json:"entries,omitempty"`
	Inserted int    `json:"inserted,omitempty"`
	Updated  int    `json:"updated,omitempty"`
	Error    string `json:"error,omitempty"`
}

// report 是一次导入的统计。计划模式没有 inserted / updated；Skipped 的键是 hidden / binary / empty / unreadable。
type report struct {
	Mode       string         `json:"mode"` // plan | apply
	Root       string         `json:"root"`
	Dir        string         `json:"dir"`     // 相对导入根目录；空 = 全部
	Scanned    int            `json:"scanned"` // 走到的普通文件（含跳过的）
	Files      int            `json:"files"`   // 解析过的文件
	Entries    int            `json:"entries"` // 解析出的条目
	Inserted   int            `json:"inserted"`
	Updated    int            `json:"updated"`
	Failed     int            `json:"failed_files"`
	Truncated  bool           `json:"truncated"`
	Skipped    map[string]int `json:"skipped"`
	Formats    map[string]int `json:"formats"`
	Categories map[string]int `json:"categories"`
	Severities map[string]int `json:"severities"`
	Failures   []fileResult   `json:"failures"`

	maxFailures int
}

func newReport(mode, root, dir string, maxFailures int) *report {
	return &report{
		Mode: mode, Root: root, Dir: dir, maxFailures: maxFailures,
		Skipped: map[string]int{}, Formats: map[string]int{}, Categories: map[string]int{}, Severities: map[string]int{},
	}
}

// add 记一个文件的结果：格式按文件计（与界面目录导入的结果一致），条目按解析出的每一处计、类别与
// 严重度跟着条目走；有错的文件计一笔失败，清单只留前 maxFailures 条。
func (r *report) add(file string, res poc.ParseResult, inserted, updated int, err error) {
	r.Files++
	r.Inserted += inserted
	r.Updated += updated
	for _, in := range res.Inputs {
		r.Entries++
		r.Categories[in.Category]++
		r.Severities[in.Severity]++
	}
	if err != nil {
		r.Failed++
		if len(r.Failures) < r.maxFailures {
			r.Failures = append(r.Failures, fileResult{
				File: file, Format: res.Format, Entries: len(res.Inputs), Inserted: inserted, Updated: updated, Error: err.Error(),
			})
		}
		return
	}
	r.Formats[res.Format]++
}

// resolveImportDir 把 -root / -dir 收成「要导入的绝对目录 + 它相对导入根目录的路径」。dir 必须是根目录
// 本身或里面一个存在的真实目录：按 Clean 后的绝对路径比路径段（filepath.Rel），不按字符串前缀。
func resolveImportDir(root, dir string) (string, string, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", "", err
	}
	if !isDir(rootAbs) {
		return "", "", fmt.Errorf("导入根目录不存在或不是目录：%s", rootAbs)
	}
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return rootAbs, "", nil
	}
	dir = filepath.FromSlash(dir)
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(rootAbs, dir)
	}
	rel, err := filepath.Rel(rootAbs, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("目录 %q 不在导入根目录 %s 里面", dir, rootAbs)
	}
	if !isDir(dir) {
		return "", "", fmt.Errorf("目录不存在或不是目录：%s", dir)
	}
	return dir, rel, nil
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// validateOptions 检查 -max-files / -failures：一个参数一句话，各带上限。
func validateOptions(opt options) error {
	if opt.maxFiles <= 0 || opt.maxFiles > maxMaxFiles {
		return fmt.Errorf("-max-files 要在 1 到 %d 之间，给的是 %d", maxMaxFiles, opt.maxFiles)
	}
	if opt.maxFailures < 0 || opt.maxFailures > maxMaxFailures {
		return fmt.Errorf("-failures 要在 0 到 %d 之间，给的是 %d", maxMaxFailures, opt.maxFailures)
	}
	return nil
}

var errFileLimit = errors.New("poc import file limit reached")

// scanFiles 走一遍目录，返回要解析的文件（相对导入根目录、正斜杠）与跳过的计数，口径与界面目录导入
// 一致：只要普通文件，隐藏文件、二进制扩展名、空文件与版本库内部目录不进去。dirRoot 是调用方以导入
// 根目录为界开好的 os.Root（符号链接逃不出根目录）。超过 maxFiles 就停并标 truncated。
func scanFiles(dirRoot *os.Root, rel string, maxFiles int) (files []string, skipped map[string]int, truncated bool, err error) {
	skipped = map[string]int{}
	start := "."
	if rel != "" {
		start = filepath.ToSlash(rel)
	}
	err = fs.WalkDir(dirRoot.FS(), start, func(path string, d fs.DirEntry, walkErr error) error {
		switch {
		case walkErr != nil:
			skipped["unreadable"]++ // 这一项读不了（没权限、是个进不去的链接）：记一笔，继续走
			return nil
		case path == start:
			return nil
		}
		name := filepath.Base(path)
		if d.IsDir() {
			if poc.SkipDir(name) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		switch {
		case strings.HasPrefix(name, "."):
			skipped["hidden"]++
			return nil
		case poc.BinaryExt(filepath.Ext(name)):
			skipped["binary"]++
			return nil
		case err != nil || info.Size() == 0:
			skipped["empty"]++
			return nil
		}
		if len(files) >= maxFiles {
			truncated = true
			return errFileLimit
		}
		files = append(files, path)
		return nil
	})
	if errors.Is(err, errFileLimit) {
		err = nil
	}
	return files, skipped, truncated, err
}

// parseOne 读一份文件并解析，rel 是它相对导入根目录的路径（正斜杠）。经 dirRoot 读；超过单条正文上限的
// 整份跳过。
func parseOne(dirRoot *os.Root, rel string) (poc.ParseResult, error) {
	native := filepath.FromSlash(rel)
	file, err := dirRoot.Open(native)
	if err != nil {
		return poc.ParseResult{}, err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, poc.MaxContentBytes+1))
	if err != nil {
		return poc.ParseResult{}, err
	}
	if len(raw) > poc.MaxContentBytes {
		return poc.ParseResult{}, fmt.Errorf("文件超过 %d 字节", poc.MaxContentBytes)
	}
	return poc.ParseDirFile(dirRoot.Name(), native, raw)
}

// importDir 是执行体：走目录、逐份解析，apply 时入库，把统计写到 stdout。pg 只在 apply 时写；计划模式
// 不读它（run 在计划模式下根本不连库）。
func importDir(ctx context.Context, pg *db.DB, opt options, stdout *json.Encoder) (report, error) {
	dirAbs, rel, err := resolveImportDir(opt.root, opt.dir)
	if err != nil {
		return report{}, err
	}
	mode := "plan"
	if opt.apply {
		mode = "apply"
	}
	r := newReport(mode, dirAbs, filepath.ToSlash(rel), opt.maxFailures)
	// 以根目录为界的 os.Root 整次导入只开一次：走目录与逐份读文件共用。
	dirRoot, err := os.OpenRoot(dirAbs)
	if err != nil {
		return *r, fmt.Errorf("打不开导入根目录：%w", err)
	}
	defer func() { _ = dirRoot.Close() }()
	files, skipped, truncated, err := scanFiles(dirRoot, rel, opt.maxFiles)
	if err != nil {
		return *r, err
	}
	r.Skipped, r.Truncated, r.Scanned = skipped, truncated, len(files)
	for _, n := range skipped {
		r.Scanned += n
	}
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return *r, err
		}
		res, err := parseOne(dirRoot, file)
		if err == nil && opt.apply {
			var inserted, updated, failed int
			inserted, updated, failed, err = pg.UpsertParsed(ctx, res)
			if failed == 0 {
				err = nil
			}
			r.add(file, res, inserted, updated, err)
			continue
		}
		r.add(file, res, 0, 0, err)
	}
	if err := stdout.Encode(r); err != nil {
		return *r, fmt.Errorf("结果写不到标准输出: %w", err)
	}
	return *r, nil
}

func run(args []string, stdout *json.Encoder) int {
	var opt options
	var rootFlag string
	fs := flag.NewFlagSet("poc-import", flag.ContinueOnError)
	fs.BoolVar(&opt.apply, "apply", false, "真正入库（不带只看计划；须在实例停止后执行）")
	fs.StringVar(&rootFlag, "root", "", "导入根目录；不带 = 与界面目录导入相同的第一个（config.PocImportDirs）")
	fs.StringVar(&opt.dir, "dir", "", "只导入根目录下的这个子目录；不带 = 全部")
	fs.IntVar(&opt.maxFiles, "max-files", defaultMaxFiles, "最多解析多少个文件；到了就停并标 truncated")
	fs.IntVar(&opt.maxFailures, "failures", defaultMaxFailures, "失败清单最多列多少条（计数不受影响）")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := validateOptions(opt); err != nil {
		log.Printf("参数不合法：%v", err)
		return 2
	}
	opt.root = strings.TrimSpace(rootFlag)
	if opt.root == "" {
		roots := config.PocImportDirs()
		if len(roots) == 0 {
			log.Printf("读不到导入根目录（config.PocImportDirs 为空）")
			return 2
		}
		opt.root = roots[0]
	}
	// 只看计划不连库：db.Open 会执行 schema 迁移与内置数据种子，计划模式不该有这个副作用。
	var pg *db.DB
	if opt.apply {
		dsn, source, err := config.PostgresDSN()
		if err != nil {
			log.Printf("读不到数据库配置: %v", err)
			return 2
		}
		if pg, err = db.Open(dsn); err != nil {
			log.Printf("连库失败: %v", err)
			return 2
		}
		defer pg.Close()
		log.Printf("数据库配置来源: %s", source)
		log.Print("连库走的是实例同一套 db.Open：会执行与实例启动相同的幂等 schema 迁移与内置数据种子，须在实例停止后执行")
		if stats, err := pg.PocStats(context.Background()); err == nil {
			log.Printf("库里现有 PoC %d 条（启用 %d、已验证 %d）", stats.Total, stats.Enabled, stats.Verified)
		}
	}
	r, err := importDir(context.Background(), pg, opt, stdout)
	if err != nil {
		log.Printf("%v", err)
		return 2
	}
	log.Printf("模式：%s；解析 %d 个文件、%d 条目；新增 %d、更新 %d；失败 %d 个文件%s",
		map[bool]string{true: "入库", false: "只看计划"}[opt.apply], r.Files, r.Entries, r.Inserted, r.Updated, r.Failed,
		map[bool]string{true: "（到文件上限，已截断）", false: ""}[r.Truncated])
	if r.Failed > 0 {
		return 1
	}
	return 0
}

func main() {
	log.SetFlags(log.LstdFlags)
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	os.Exit(run(os.Args[1:], encoder))
}
