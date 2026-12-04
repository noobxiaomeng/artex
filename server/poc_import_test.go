package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// PoC 库目录导入的用例（真库，隔离库由 artex-wf.py 指定）。夹具在 pocs_test.go。
//
// 约定：只认配置好的根目录；根目录外的路径（带 ..、目录联接指到外面、不存在、是文件）一律 400 且一个文件都不读；
// 同一时间只跑一个，重复发起 409，可以取消。

// ---- 路径限制 ----

func TestResolvePocImportDir(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	pocWriteFile(t, filepath.Join(root, "a", "t.yaml"), "id: x")
	pocWriteFile(t, filepath.Join(outside, "t.yaml"), "id: y")
	missing := filepath.Join(base, "missing")
	cases := []struct {
		name    string
		roots   []string
		raw     string
		wantRel string
	}{
		{"根目录本身", []string{root}, root, "."},
		{"根目录里的子目录", []string{root}, filepath.Join(root, "a"), "a"},
		{"路径里带 .. 但没出去", []string{root}, filepath.Join(root, "a", "..", "a"), "a"},
		{".. 出了根目录", []string{root}, filepath.Join(root, "a", "..", "..", "outside"), ""},
		{"绝对路径在根目录外", []string{root}, outside, ""},
		{"根目录不存在", []string{missing}, missing, ""},
		{"给的是文件", []string{root}, filepath.Join(root, "a", "t.yaml"), ""},
		{"目录不存在", []string{root}, filepath.Join(root, "nope"), ""},
		{"空路径", []string{root}, "", ""},
		{"没有配置根目录", nil, root, ""},
		{"多个根目录里只有一个存在", []string{missing, root}, filepath.Join(root, "a"), "a"},
	}
	wantRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotRoot, rel, err := resolvePocImportDir(tc.roots, tc.raw)
			if tc.wantRel == "" {
				if err == nil {
					t.Fatalf("应拒绝，却放行了：%q（根 %q，相对 %q）", tc.raw, gotRoot, rel)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if gotRoot != wantRoot || rel != tc.wantRel {
				t.Fatalf("根 %q 相对 %q，want 根 %q 相对 %q", gotRoot, rel, wantRoot, tc.wantRel)
			}
		})
	}

	// 目录联接（Windows 的 junction）指到根目录外：拒绝。filepath.EvalSymlinks 不解析它，所以必须逐级看。
	if makeJunction(t, filepath.Join(root, "a", "escape"), outside) {
		if _, _, err := resolvePocImportDir([]string{root}, filepath.Join(root, "a", "escape")); err == nil {
			t.Fatal("目录联接指到根目录外应拒绝")
		}
	}
	// 符号链接：不管指到哪里都不收（路径一路上不能有链接），并说明原因。建符号链接要权限，没有就跳过。
	fileLink := filepath.Join(root, "a", "t-link.yaml")
	if err := os.Symlink(filepath.Join(outside, "t.yaml"), fileLink); err != nil {
		t.Logf("建不了符号链接，跳过：%v", err)
	} else {
		if _, _, err := resolvePocImportDir([]string{root}, fileLink); err == nil || !strings.Contains(err.Error(), "符号链接") {
			t.Fatalf("符号链接应拒绝并说明原因：%v", err)
		}
		if err := os.Symlink(filepath.Join(root, "a"), filepath.Join(root, "inner")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := resolvePocImportDir([]string{root}, filepath.Join(root, "inner")); err == nil {
			t.Fatal("指向根目录内的符号链接同样应拒绝")
		}
	}
	// 根目录自己是个目录联接：允许（那是运维配的）。
	rootLink := filepath.Join(base, "root-link")
	if makeJunction(t, rootLink, root) {
		if gotRoot, rel, err := resolvePocImportDir([]string{rootLink}, filepath.Join(rootLink, "a")); err != nil || gotRoot != rootLink || rel != "a" {
			t.Fatalf("根目录是目录联接时应放行：root=%q rel=%q err=%v", gotRoot, rel, err)
		}
	}
	// Windows 的路径不分大小写。
	if runtime.GOOS == "windows" {
		if _, rel, err := resolvePocImportDir([]string{root}, strings.ToUpper(filepath.Join(root, "a"))); err != nil || !strings.EqualFold(rel, "a") {
			t.Fatalf("Windows 路径不分大小写，应放行：rel=%q err=%v", rel, err)
		}
	}
}

func TestPocImportDirRejectsOutsideRoots(t *testing.T) {
	f := newPocFixture(t)
	pocWriteFile(t, filepath.Join(f.root, "a", "inside.yaml"), string(pocTestTemplate("inside-one", "Inside One")))
	pocWriteFile(t, filepath.Join(f.outside, "secret.yaml"), string(pocTestTemplate("outside-secret", "Outside Secret")))
	missingRoot := filepath.Join(t.TempDir(), "missing")

	// 目录联接指到根目录外。
	dirBody := func(path string) string {
		t.Helper()
		raw, err := json.Marshal(map[string]string{"path": path})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	cases := []struct {
		name, body string
	}{
		{"带 .. 出了根目录", dirBody(filepath.Join(f.root, "a", "..", "..", filepath.Base(f.outside)))},
		{"绝对路径在根目录外", dirBody(f.outside)},
		{"给的是文件", dirBody(filepath.Join(f.root, "a", "inside.yaml"))},
		{"目录不存在", dirBody(filepath.Join(f.root, "nope"))},
		{"空路径", dirBody("")},
		{"请求里没带 path", `{}`},
		{"请求体不是 JSON", `not json`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.do(http.MethodPost, "/api/pocs/import-dir", tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("根目录外的路径应 400，got %d %s", rec.Code, rec.Body.String())
			}
		})
	}
	// 根目录不存在：请求它也不行。
	t.Setenv("ARTEX_POC_IMPORT_DIRS", missingRoot)
	if rec := f.do(http.MethodPost, "/api/pocs/import-dir", dirBody(missingRoot)); rec.Code != http.StatusBadRequest {
		t.Fatalf("根目录不存在应 400，got %d %s", rec.Code, rec.Body.String())
	}
	t.Setenv("ARTEX_POC_IMPORT_DIRS", f.root)
	escape := filepath.Join(f.root, "a", "escape")
	if makeJunction(f.t, escape, f.outside) {
		if rec := f.do(http.MethodPost, "/api/pocs/import-dir", dirBody(escape)); rec.Code != http.StatusBadRequest {
			t.Fatalf("目录联接指到根目录外应 400，got %d %s", rec.Code, rec.Body.String())
		}
	}

	// 一个文件都没读：没有任务，库里一条都没有。
	rec := f.do(http.MethodGet, "/api/pocs/import-jobs", "")
	var list struct {
		Jobs []pocJobView `json:"jobs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != http.StatusOK || len(list.Jobs) != 0 {
		t.Fatalf("被拒的请求不应留下任务：%d %s", rec.Code, rec.Body.String())
	}
	if n := f.count(); n != 0 {
		t.Fatalf("被拒的请求不应读任何文件，库里却有 %d 条", n)
	}
}

// ---- 目录导入任务 ----

func TestPocImportDirJob(t *testing.T) {
	f := newPocFixture(t)
	dir := filepath.Join(f.root, "a")
	pocWriteFile(t, filepath.Join(dir, "one.yaml"), string(pocTestTemplate("dir-one", "Dir One")))
	pocWriteFile(t, filepath.Join(dir, "sub", "two.yml"), string(pocTestTemplate("dir-two", "Dir Two")))
	pocWriteFile(t, filepath.Join(dir, "notes", "n.md"), "# 笔记标题\n\n正文里提到 CVE-2020-1234\n")
	pocWriteFile(t, filepath.Join(dir, "img.png"), "not really an image")
	pocWriteFile(t, filepath.Join(dir, "empty.yaml"), "")
	pocWriteFile(t, filepath.Join(f.root, ".git", "hidden.yaml"), string(pocTestTemplate("git-hidden", "Git Hidden")))
	pocWriteFile(t, filepath.Join(f.outside, "secret.yaml"), string(pocTestTemplate("outside-secret", "Outside Secret")))
	makeJunction(t, filepath.Join(dir, "escape"), f.outside)

	job := f.startImport(dir)
	if job.State != "done" || job.Error != "" {
		t.Fatalf("任务应正常结束：%+v", job)
	}
	// 三个素材文件；图片、空文件、隐藏目录、指向外面的目录联接都不进。
	if job.Files != 3 || job.Inserted != 3 || job.Updated != 0 || job.Failed != 0 || job.Truncated {
		t.Fatalf("计数：%+v", job)
	}
	if job.Formats["nuclei"] != 2 || job.Formats["markdown"] != 1 {
		t.Fatalf("格式：%v", job.Formats)
	}
	if job.FinishedAt == nil || job.StartedAt.IsZero() {
		t.Fatalf("应记下起止时间：%+v", job)
	}
	keys := f.keys()
	if len(keys) != 3 || keys[0] != "nuclei:dir-one" || keys[1] != "nuclei:dir-two" || !strings.HasPrefix(keys[2], "path:") {
		t.Fatalf("身份：模板按 id（nuclei:…），没有模板 id 的笔记按路径（path:…），实际 %v", keys)
	}
	var source string
	if err := f.d.QueryRow(`SELECT source FROM pocs WHERE key=$1`, keys[2]).Scan(&source); err != nil || source != "markdown" {
		t.Fatalf("笔记的来源：source=%q err=%v", source, err)
	}

	// 再导一次全部是更新；只导入子目录，身份不变（根目录算进指纹），还是那几条。
	again := f.startImport(dir)
	if again.State != "done" || again.Inserted != 0 || again.Updated != 3 || f.count() != 3 {
		t.Fatalf("重复导入应全部是更新：%+v count=%d", again, f.count())
	}
	sub := f.startImport(filepath.Join(dir, "notes"))
	if sub.State != "done" || sub.Inserted != 0 || sub.Updated != 1 || f.count() != 3 {
		t.Fatalf("只导入子目录不应多出条目：%+v count=%d", sub, f.count())
	}

	// 最近的任务列得出来，新的在前；查不到的任务 404。
	rec := f.do(http.MethodGet, "/api/pocs/import-jobs", "")
	var list struct {
		Jobs []pocJobView `json:"jobs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != http.StatusOK || len(list.Jobs) != 3 {
		t.Fatalf("任务列表：%d %s", rec.Code, rec.Body.String())
	}
	if list.Jobs[0].ID != sub.ID || list.Jobs[2].ID != job.ID {
		t.Fatalf("任务列表应新的在前：%v", list.Jobs)
	}
	if rec := f.do(http.MethodGet, "/api/pocs/import-jobs/nope", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("查不到的任务应 404，got %d", rec.Code)
	}
}

func TestPocImportDirBusyAndCancel(t *testing.T) {
	f := newPocFixture(t)
	dir := filepath.Join(f.root, "a")
	pocWriteFile(t, filepath.Join(dir, "one.yaml"), string(pocTestTemplate("busy-one", "Busy One")))

	// 用一个卡住不动的桩占着「在跑」的位置。
	blocked := make(chan struct{})
	stub := func(job *pocImportJob) {
		defer close(blocked)
		<-job.ctx.Done()
	}
	root, rel, err := resolvePocImportDir([]string{f.root}, dir)
	if err != nil {
		t.Fatal(err)
	}
	running, err := f.s.startPocImport(root, rel, stub)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{"path": dir})
	if rec := f.do(http.MethodPost, "/api/pocs/import-dir", string(raw)); rec.Code != http.StatusConflict {
		t.Fatalf("进行中再发起应 409，got %d %s", rec.Code, rec.Body.String())
	}
	if job, code := f.importJob(running.id); code != http.StatusOK || job.State != "running" {
		t.Fatalf("应查到在跑的任务：%d %+v", code, job)
	}

	// 取消：立刻报已取消；执行体随后退出。
	rec := f.do(http.MethodDelete, "/api/pocs/import-jobs/"+running.id, "")
	job := pocJobView{}
	if err := json.Unmarshal(rec.Body.Bytes(), &job); err != nil || rec.Code != http.StatusOK || job.State != "cancelled" || job.FinishedAt == nil {
		t.Fatalf("取消：%d %s", rec.Code, rec.Body.String())
	}
	select {
	case <-blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("取消后执行体没有退出")
	}

	// 取消了的任务不再占位：可以再发起，这次是真的跑。
	done := f.startImport(dir)
	if done.State != "done" || done.Inserted != 1 {
		t.Fatalf("取消之后应能重新发起并导入：%+v", done)
	}
	// 结束的任务可以删掉；删掉之后查不到；不存在的 404。
	rec = f.do(http.MethodDelete, "/api/pocs/import-jobs/"+running.id, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"deleted"`) {
		t.Fatalf("删除已结束的任务：%d %s", rec.Code, rec.Body.String())
	}
	if rec := f.do(http.MethodGet, "/api/pocs/import-jobs/"+running.id, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("删掉的任务应查不到，got %d", rec.Code)
	}
	if rec := f.do(http.MethodDelete, "/api/pocs/import-jobs/nope", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("不存在的任务应 404，got %d", rec.Code)
	}
}

func TestPocImportDirTruncation(t *testing.T) {
	f := newPocFixture(t)
	dir := filepath.Join(f.root, "t")
	for i := 1; i <= 3; i++ {
		pocWriteFile(t, filepath.Join(dir, fmt.Sprintf("t%d.yaml", i)),
			string(pocTestTemplate(fmt.Sprintf("cap-%d", i), fmt.Sprintf("Cap %d", i))))
	}
	saved := pocImportMaxFiles
	pocImportMaxFiles = 2
	t.Cleanup(func() { pocImportMaxFiles = saved })

	job := f.startImport(dir)
	if job.State != "done" || !job.Truncated || job.Files != 2 || job.Inserted != 2 {
		t.Fatalf("碰到上限应停下并标 truncated：%+v", job)
	}
	if n := f.count(); n != 2 {
		t.Fatalf("只应导入上限内的文件，库里 %d 条", n)
	}
}
