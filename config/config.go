// Package config loads runtime configuration from a JSON file, with environment
// variables taking precedence. Currently it carries the PostgreSQL connection.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Database is the PostgreSQL connection config. Either set DSN directly, or set
// the component fields and a DSN is assembled from them.
type Database struct {
	DSN      string `json:"dsn"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	DBName   string `json:"dbname"`
	SSLMode  string `json:"sslmode"`
}

// Config is the on-disk config file shape.
type Config struct {
	Database      Database `json:"database"`
	SkillDir      string   `json:"skill_dir"`
	PocImportDirs []string `json:"poc_import_dirs"`
}

// BaseDir is the directory that anchors all runtime artifacts (config.json and
// the data/ store). It is the directory the running binary lives in, so a
// distributed executable keeps its files next to itself on any OS (Windows,
// Linux, …) regardless of the working directory it is launched from.
//
// When launched via `go run`, the binary is throwaway: it sits either in a temp
// build dir (cache miss → fresh link) OR straight inside the Go build cache
// (cache hit → run from $GOCACHE/.../...-d). We detect both and fall back to the
// current working directory so dev artifacts (data/, transcripts) and config
// resolve against the project dir, not the throwaway binary's location.
func BaseDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	dir := filepath.Dir(exe)
	if isGoRunDir(dir) {
		return "." // throwaway `go run` binary → use CWD
	}
	return dir
}

// isGoRunDir reports whether dir is where `go run` parked its executable: under
// the system temp dir (cache miss), or anywhere inside a Go build cache
// (…/go-build/…, the cache-hit case — NOT under os.TempDir(), which is why the
// old temp-only check failed intermittently). In both cases the binary is
// throwaway, so config/data must resolve against the CWD.
func isGoRunDir(dir string) bool {
	if tmp := os.TempDir(); tmp != "" {
		if rel, err := filepath.Rel(tmp, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	for _, seg := range strings.Split(filepath.ToSlash(dir), "/") {
		if seg == "go-build" {
			return true
		}
	}
	return false
}

// Path returns the config file path. Resolution order:
//  1. env ARTEX_CONFIG (explicit override)
//  2. ./config.json in the current working directory (running from the project
//     dir — robust no matter where `go run` placed the temp/cached binary)
//  3. config.json next to the executable (a distributed binary keeps it beside)
//
// The first existing file wins. If none exist, the CWD path is returned so the
// "not found" message points at the project dir the user most likely expected.
func Path() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_CONFIG")); v != "" {
		return v
	}
	var candidates []string
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "config.json"))
	}
	candidates = append(candidates, filepath.Join(BaseDir(), "config.json"))
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return candidates[0]
}

// Load reads and parses the config file. A missing/unreadable file yields a zero
// Config (so callers fall back to defaults) rather than an error.
func Load() Config {
	c, _ := LoadChecked()
	return c
}

// LoadChecked is Load plus the distinction between "there is no config file" and
// "the config file is there but cannot be used".
//
// 以前 Load 把 Unmarshal 的错误丢掉，一份写坏的 config.json（例如安装脚本把带引号
// 的口令直接插进未转义的 heredoc）只表现为「未找到数据库配置」，用户看不出真正的原因。
// 文件不存在仍然返回零值 + nil（这是正常路径：只用环境变量部署）。
func LoadChecked() (Config, error) {
	var c Config
	path := Path()
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return c, nil
		}
		return c, fmt.Errorf("读取配置文件 %s 失败：%w", path, err)
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("配置文件 %s 解析失败（JSON 格式有误）：%w", path, err)
	}
	return c, nil
}

// SkillDir returns the skill root directory with precedence:
//
//	env ARTEX_SKILL_DIR  >  config file (skill_dir)  >  BaseDir()/skills
//
// The directory is created if it does not exist.
func SkillDir() string {
	var d string
	if v := strings.TrimSpace(os.Getenv("ARTEX_SKILL_DIR")); v != "" {
		d = v
	} else if v := strings.TrimSpace(Load().SkillDir); v != "" {
		d = v
	} else {
		d = filepath.Join(BaseDir(), "skills")
	}
	_ = os.MkdirAll(d, 0o755)
	return d
}

// PocImportDirs returns the root directories the PoC library may import from, with precedence:
//
//	env ARTEX_POC_IMPORT_DIRS  >  config file (poc_import_dirs)  >  BaseDir()/pocs
//
// The env value is a path list separated by os.PathListSeparator. Blank and duplicate entries are
// dropped and the rest normalized to absolute paths. Unlike SkillDir, the directories are NOT
// created here: an import root the operator never made should show up as missing, not quietly
// appear as an empty folder.
func PocImportDirs() []string {
	if dirs := cleanDirList(strings.Split(os.Getenv("ARTEX_POC_IMPORT_DIRS"), string(os.PathListSeparator))); len(dirs) > 0 {
		return dirs
	}
	if dirs := cleanDirList(Load().PocImportDirs); len(dirs) > 0 {
		return dirs
	}
	return cleanDirList([]string{filepath.Join(BaseDir(), "pocs")})
}

// cleanDirList drops blank and duplicate entries and normalizes the rest to absolute paths
// (only cleaned, when the working directory cannot be determined).
func cleanDirList(dirs []string) []string {
	out := []string{}
	seen := make(map[string]bool, len(dirs))
	for _, dir := range dirs {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		if abs, err := filepath.Abs(dir); err == nil {
			dir = abs
		} else {
			dir = filepath.Clean(dir)
		}
		if seen[dir] {
			continue
		}
		seen[dir] = true
		out = append(out, dir)
	}
	return out
}

// PostgresDSN resolves the connection string with precedence:
//
//	env ARTEX_PG_DSN  >  config file (database.dsn, or assembled from fields)
//
// There is NO built-in fallback: when neither source supplies a database config,
// it returns an error naming the config path it inspected, so startup fails loudly
// instead of silently connecting to a wrong default. source describes where the
// DSN came from (for startup logging).
func PostgresDSN() (dsn, source string, err error) {
	if v := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")); v != "" {
		return v, "环境变量 ARTEX_PG_DSN", nil
	}
	cfg, err := LoadChecked()
	if err != nil {
		// 文件在但读不了 / 解析不了：把真正的原因带出来，不要退化成「未找到数据库配置」。
		return "", "", err
	}
	db := cfg.Database
	if d := strings.TrimSpace(db.DSN); d != "" {
		return d, "配置文件 " + Path() + " (database.dsn)", nil
	}
	if db.Host != "" || db.DBName != "" || db.User != "" {
		return db.buildDSN(), "配置文件 " + Path() + " (database 字段)", nil
	}
	return "", "", fmt.Errorf("未找到数据库配置：环境变量 ARTEX_PG_DSN 未设置，且配置文件 %s 未提供 database（dsn 或 host/user/dbname）。请创建该配置文件或设置环境变量后重试", Path())
}

func (d Database) buildDSN() string {
	host := d.Host
	if host == "" {
		host = "127.0.0.1"
	}
	port := d.Port
	if port == 0 {
		port = 5432
	}
	ssl := d.SSLMode
	if ssl == "" {
		ssl = "disable"
	}
	u := url.URL{
		Scheme: "postgres",
		Host:   host + ":" + strconv.Itoa(port),
		Path:   "/" + d.DBName,
	}
	if d.User != "" {
		if d.Password != "" {
			u.User = url.UserPassword(d.User, d.Password)
		} else {
			u.User = url.User(d.User)
		}
	}
	u.RawQuery = url.Values{"sslmode": {ssl}}.Encode()
	return u.String()
}

// String is a redacted view of the resolved DSN (password masked) for logging.
//
// 两种写法都处理：
//   - URL 形态（postgres://user:pass@host/db）：走 url.Parse 打码；
//   - libpq 关键字值对形态（host=… password=…）：走正则遮码。
//
// 先尝试 url.Parse：成功且是 URL 形态（有 scheme）就走 URL 打码；只有「解析失败」
// 或「解析出来没有 scheme」（说明是 libpq 形态）才走关键字形态。不能先检测
// `host=` / `password=`——URL 的查询参数里也可能有这两个键（`?host=/var/run/postgresql`）。
func Redact(dsn string) string {
	u, err := url.Parse(dsn)
	if err == nil && u.Scheme != "" {
		// URL 形态：打码 userinfo。
		if u.User != nil {
			if _, hasPw := u.User.Password(); hasPw {
				u.User = url.UserPassword(u.User.Username(), "****")
			}
		}
		// pgx 会把 URL 查询键并入连接设置；?password= 也是一条真实口令入口。
		return redactKeywordDSN(u.String())
	}
	// 解析失败或没有 scheme：先试 URL 形态（含 :// 且有 @），再按 libpq 关键字形态处理。
	if masked, ok := redactURLLike(dsn); ok {
		return masked
	}
	return redactKeywordDSN(dsn)
}

// redactURLLike 对「含 :// 且有 @」的 URL 形态做 userinfo 打码（用于 url.Parse 失败的兜底）。
func redactURLLike(s string) (string, bool) {
	i := strings.Index(s, "://")
	if i < 0 {
		return s, false
	}
	rest := s[i+3:]
	// @ 只可能属于 userinfo 的 authority 段；不要扫查询串或 fragment 里的 @。
	end := strings.IndexAny(rest, "/?#")
	authority := rest
	if end >= 0 {
		authority = rest[:end]
	}
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return s, false
	}
	return redactKeywordDSN(s[:i+3] + "****" + rest[at:]), true
}

var redactPasswordRe = regexp.MustCompile(`(?i)(password\s*=\s*)('((?:[^'\\]|\\.)*)'|"((?:[^"'\\]|\\.)*)"|[^\s&]+)`)

// redactKeywordDSN 对 libpq 关键字值对形态做打码（password=…）。
func redactKeywordDSN(s string) string {
	return redactPasswordRe.ReplaceAllStringFunc(s, func(m string) string {
		eq := strings.Index(m, "=")
		if eq < 0 {
			return m
		}
		prefix := m[:eq+1]
		rest := m[eq+1:]
		if strings.HasPrefix(rest, "'") && strings.HasSuffix(rest, "'") {
			return prefix + "'****'"
		}
		if strings.HasPrefix(rest, `"`) && strings.HasSuffix(rest, `"`) {
			return prefix + `"****"`
		}
		return prefix + "****"
	})
}
