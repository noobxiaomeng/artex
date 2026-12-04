package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("ARTEX_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("ARTEX_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

// absDir 是用例里算期望值用的：规整成绝对路径（与 cleanDirList 同一口径）。
func absDir(t *testing.T, dir string) string {
	t.Helper()
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func TestPocImportDirsPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "nope.json"))
	sep := string(os.PathListSeparator)

	// 默认是 BaseDir()/pocs；与 SkillDir 不同，这里不自动建目录。
	defaultDir := absDir(t, filepath.Join(BaseDir(), "pocs"))
	_, statErr := os.Stat(defaultDir)
	existedBefore := statErr == nil
	t.Setenv("ARTEX_POC_IMPORT_DIRS", "")
	if got := PocImportDirs(); !reflect.DeepEqual(got, []string{defaultDir}) {
		t.Fatalf("默认值：got %v want [%s]", got, defaultDir)
	}
	if _, err := os.Stat(defaultDir); !existedBefore && err == nil {
		t.Fatalf("不应自动建目录，但 %s 被建出来了", defaultDir)
	}

	// 配置文件：数组；去空白项、去重复、规整成绝对路径。
	if err := os.WriteFile(cfgPath, []byte(`{"poc_import_dirs":[" /a/pocs ", "", "/b/nuclei-templates", "/a/pocs"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", cfgPath)
	fromFile := []string{absDir(t, "/a/pocs"), absDir(t, "/b/nuclei-templates")}
	if got := PocImportDirs(); !reflect.DeepEqual(got, fromFile) {
		t.Fatalf("配置文件：got %v want %v", got, fromFile)
	}

	// 环境变量优先：按路径列表分隔符切，空项不算。
	t.Setenv("ARTEX_POC_IMPORT_DIRS", " /e/env-a "+sep+sep+" /e/env-b ")
	if got, want := PocImportDirs(), []string{absDir(t, "/e/env-a"), absDir(t, "/e/env-b")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("环境变量：got %v want %v", got, want)
	}
	// 环境变量里只有分隔符和空白：当没设，退回配置文件。
	t.Setenv("ARTEX_POC_IMPORT_DIRS", sep+"  ")
	if got := PocImportDirs(); !reflect.DeepEqual(got, fromFile) {
		t.Fatalf("环境变量为空时应退回配置文件：got %v want %v", got, fromFile)
	}
}
