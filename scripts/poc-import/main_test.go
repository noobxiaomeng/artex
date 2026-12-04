package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/Autumn-27/artex/poc"
)

// 本文件的用例钉住运维工具 scripts/poc-import 的三段：目录范围的限制、走目录时哪些文件不进去、
// 统计口径；入库那一段走真实库（与界面目录导入同一条 UpsertPoc 路径，按身份幂等）。

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// openRootT 以 root 为界开一个 os.Root（整次导入只开一次，扫描与逐份读文件共用），用例结束关掉。
func openRootT(t *testing.T, root string) *os.Root {
	t.Helper()
	dirRoot, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dirRoot.Close() })
	return dirRoot
}

// TestValidateOptions：-max-files / -failures 各自一句话、各带上限（再大的值只可能是手误）。
func TestValidateOptions(t *testing.T) {
	if err := validateOptions(options{maxFiles: defaultMaxFiles, maxFailures: defaultMaxFailures}); err != nil {
		t.Fatalf("默认值应通过：%v", err)
	}
	if err := validateOptions(options{maxFiles: maxMaxFiles, maxFailures: maxMaxFailures}); err != nil {
		t.Fatalf("上限本身应通过：%v", err)
	}
	for _, c := range []struct {
		opt  options
		want string
	}{
		{options{maxFiles: 0, maxFailures: 5}, "-max-files"},
		{options{maxFiles: -1, maxFailures: 5}, "-max-files"},
		{options{maxFiles: maxMaxFiles + 1, maxFailures: 5}, "-max-files"},
		{options{maxFiles: 100, maxFailures: -1}, "-failures"},
		{options{maxFiles: 100, maxFailures: maxMaxFailures + 1}, "-failures"},
	} {
		err := validateOptions(c.opt)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v 应报 %q，得到 %v", c.opt, c.want, err)
		}
	}
}

// TestResolveImportDir 钉住 -dir 的范围：必须是导入根目录本身或里面的一个存在的目录，逃出根目录的不行。
func TestResolveImportDir(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "nuclei", "http")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}

	if abs, rel, err := resolveImportDir(root, ""); err != nil || abs != root || rel != "" {
		t.Fatalf("不带 dir 应是整个根目录：abs=%q rel=%q err=%v", abs, rel, err)
	}
	if abs, rel, err := resolveImportDir(root, "nuclei"); err != nil || abs != filepath.Join(root, "nuclei") || rel != "nuclei" {
		t.Fatalf("根目录里的子目录：abs=%q rel=%q err=%v", abs, rel, err)
	}
	if abs, rel, err := resolveImportDir(root, filepath.Join("nuclei", "http")); err != nil || abs != sub || rel != filepath.Join("nuclei", "http") {
		t.Fatalf("更深一层：abs=%q rel=%q err=%v", abs, rel, err)
	}

	outside := t.TempDir()
	for _, bad := range []string{"..", filepath.Join("..", "x"), outside, "missing"} {
		if _, _, err := resolveImportDir(root, bad); err == nil {
			t.Errorf("dir %q 不该通过", bad)
		}
	}
}

// TestScanFiles 钉住走目录的口径，与界面目录导入一致：只要普通文件，隐藏文件、二进制扩展名、空文件
// 与版本库内部目录不进去；超过上限就停并标 truncated。
func TestScanFiles(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "a.yaml"), "id: a")
	writeFile(t, filepath.Join(root, "b.json"), "{}")
	writeFile(t, filepath.Join(root, "c"), "plain text")
	writeFile(t, filepath.Join(root, "notes", "README.md"), "# notes")
	writeFile(t, filepath.Join(root, "sub", "dir", "d.yaml"), "id: d")
	writeFile(t, filepath.Join(root, ".hidden.yaml"), "id: h")
	writeFile(t, filepath.Join(root, "img.png"), "binary")
	writeFile(t, filepath.Join(root, "empty.yaml"), "")
	writeFile(t, filepath.Join(root, ".git", "g.yaml"), "id: g")
	writeFile(t, filepath.Join(root, "node_modules", "x.yaml"), "id: x")
	if err := os.MkdirAll(filepath.Join(root, "emptydir"), 0o755); err != nil {
		t.Fatal(err)
	}

	files, skipped, truncated, err := scanFiles(openRootT(t, root), "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a.yaml", "b.json", "c", filepath.ToSlash(filepath.Join("notes", "README.md")), filepath.ToSlash(filepath.Join("sub", "dir", "d.yaml"))}
	if !slices.Equal(files, want) {
		t.Errorf("要解析的文件 = %q，期望 %q", files, want)
	}
	if skipped["hidden"] != 1 || skipped["binary"] != 1 || skipped["empty"] != 1 {
		t.Errorf("跳过的计数 = %v，期望 hidden=1 binary=1 empty=1", skipped)
	}
	if truncated {
		t.Error("没到上限不该标 truncated")
	}

	if files, _, truncated, err := scanFiles(openRootT(t, root), "", 2); err != nil || len(files) != 2 || !truncated {
		t.Errorf("到上限应停下并标 truncated：files=%q truncated=%v err=%v", files, truncated, err)
	}
}

// TestReportTally 钉住统计口径：格式按文件计，条目按解析出的每一处计、类别 / 严重度跟着条目走；解析
// 失败一份文件记一条，失败清单封顶但计数照加。
func TestReportTally(t *testing.T) {
	r := newReport("plan", `E:\ARTEX\pocs`, "nuclei", 2)
	res := poc.ParseResult{Format: "nuclei", Inputs: []poc.Input{
		{Category: poc.CategoryRecon, Severity: "info"},
		{Category: poc.CategoryVerify, Severity: "high"},
		{Severity: "critical"},
	}}
	r.add("a.yaml", res, 0, 0, nil)
	if r.Files != 1 || r.Entries != 3 || r.Formats["nuclei"] != 1 {
		t.Errorf("files=%d entries=%d formats=%v", r.Files, r.Entries, r.Formats)
	}
	if r.Categories[poc.CategoryRecon] != 1 || r.Categories[poc.CategoryVerify] != 1 || r.Categories[""] != 1 ||
		r.Severities["info"] != 1 || r.Severities["high"] != 1 || r.Severities["critical"] != 1 {
		t.Errorf("categories=%v severities=%v", r.Categories, r.Severities)
	}
	for i := range 3 {
		r.add(fmt.Sprintf("bad%d.yaml", i), poc.ParseResult{}, 0, 0, errors.New("boom"))
	}
	if r.Failed != 3 || r.Entries != 3 {
		t.Errorf("failed=%d entries=%d，期望 failed=3、条目不因失败增加", r.Failed, r.Entries)
	}
	if len(r.Failures) != 2 || !strings.Contains(r.Failures[0].Error, "boom") {
		t.Errorf("失败清单应只留前 2 条并带错误文案：%+v", r.Failures)
	}
}

// TestParseOne 走真实解析：nuclei 模板按 nuclei 格式解析出一条，info 严重度归信息收集。
func TestParseOne(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "t", "probe.yaml"), `id: ops-poc-import-parseone
info:
  name: Parse One Fixture
  author: ops
  severity: info
  description: fixture
http:
  - method: GET
    path:
      - "{{BaseURL}}/fixture"
`)
	dirRoot := openRootT(t, root)
	res, err := parseOne(dirRoot, "t/probe.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if res.Format != "nuclei" || len(res.Inputs) != 1 || res.Inputs[0].Category != poc.CategoryRecon || res.Inputs[0].Source != "nuclei" {
		t.Fatalf("解析结果不对：format=%q inputs=%+v", res.Format, res.Inputs)
	}
	if _, err := parseOne(dirRoot, "t/missing.yaml"); err == nil {
		t.Fatal("文件不存在应报错")
	}
	// 读不出根目录以外的文件（以根目录为界）。
	if _, err := parseOne(dirRoot, "../outside.yaml"); err == nil {
		t.Fatal("根目录以外的路径应报错")
	}
}

// TestImportDirIsIdempotent 走真实库：入库走 db.UpsertPoc（模板身份 <来源>:<id>），第一遍全是新插入，
// 第二遍全是更新、条目数不变；只看计划不动库。
func TestImportDirIsIdempotent(t *testing.T) {
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	dbtest.AssertCurrentDatabase(t, pg)

	root := t.TempDir()
	writeFile(t, filepath.Join(root, "nuclei", "fixture.yaml"), `id: ops-poc-import-fixture
info:
  name: Import Fixture
  author: ops
  severity: medium
  description: fixture
http:
  - method: GET
    path:
      - "{{BaseURL}}/fixture"
`)
	const key = "nuclei:ops-poc-import-fixture"
	t.Cleanup(func() {
		if _, err := pg.Exec(`DELETE FROM pocs WHERE key=$1`, key); err != nil {
			t.Errorf("清理 pocs: %v", err)
		}
	})
	countRows := func() int {
		t.Helper()
		var n int
		if err := pg.QueryRow(`SELECT count(*) FROM pocs WHERE key=$1`, key).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	opt := options{root: root, maxFiles: 100, maxFailures: 10}

	plan, err := importDir(context.Background(), pg, opt, json.NewEncoder(&bytes.Buffer{}))
	if err != nil {
		t.Fatalf("只看计划: %v", err)
	}
	if plan.Mode != "plan" || plan.Entries != 1 || plan.Files != 1 || plan.Failed != 0 || plan.Severities["medium"] != 1 || plan.Categories[poc.CategoryVerify] != 1 {
		t.Fatalf("计划统计不对：%+v", plan)
	}
	if countRows() != 0 {
		t.Fatal("只看计划不该写库")
	}

	for i, want := range []struct{ inserted, updated int }{{1, 0}, {0, 1}} {
		opt.apply = true
		got, err := importDir(context.Background(), pg, opt, json.NewEncoder(&bytes.Buffer{}))
		if err != nil {
			t.Fatalf("第 %d 遍入库: %v", i+1, err)
		}
		if got.Mode != "apply" || got.Inserted != want.inserted || got.Updated != want.updated {
			t.Errorf("第 %d 遍：inserted=%d updated=%d，期望 %d / %d", i+1, got.Inserted, got.Updated, want.inserted, want.updated)
		}
		if countRows() != 1 {
			t.Errorf("第 %d 遍之后库里应恰好一条，实际 %d", i+1, countRows())
		}
	}
}
