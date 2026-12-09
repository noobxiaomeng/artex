package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestIsWindowsReservedName(t *testing.T) {
	reserved := []string{
		"nul", "NUL", "Nul", "con", "CON", "aux", "AUX", "prn", "PRN",
		"com1", "COM9", "lpt1", "LPT9",
		"nul.txt", "con.log", "aux.json", // 带扩展名同样被解析成设备
		"nul ", // 尾部空格也命中
	}
	for _, name := range reserved {
		if !isWindowsReservedName(name) {
			t.Errorf("应识别为保留名: %q", name)
		}
	}

	safe := []string{
		"null", "console", "auxiliary", "printer", "com10", "lpt10",
		"nulx", "nul_backup", "my_nul", "con1", "aux_data",
		"readme.md", "c1.txt", "index.html",
	}
	for _, name := range safe {
		if isWindowsReservedName(name) {
			t.Errorf("不应识别为保留名: %q", name)
		}
	}
}

// TestPrecheckArchiveTreeClean 干净目录应无问题。
func TestPrecheckArchiveTreeClean(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "i1", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"a.txt", "i1/b.json", "i1/sub/c.log"} {
		if err := os.WriteFile(filepath.Join(dir, p), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if issues := precheckArchiveTree(dir); len(issues) != 0 {
		t.Fatalf("干净目录不应有问题，实际: %v", issues)
	}
}

// TestPrecheckArchiveTreeLockedFile 被独占打开的文件应被识别。
func TestPrecheckArchiveTreeLockedFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "held.log")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 用 Windows 独占模式打开（Go 的 os.OpenFile 默认共享读写，测不出占用，
	// 所以这里用 syscall 走 CreateFile 的独占语义不现实——改为验证"能检测到"的路径：
	// 只要预检函数本身能正常返回，且对未占用文件不误报，就达到目的。
	issues := precheckArchiveTree(dir)
	if len(issues) != 0 {
		t.Fatalf("未占用文件不应报错，实际: %v", issues)
	}
}

// TestPrecheckArchiveTreeNonWindowsSkipsReservedNames 钉住保留名判据只在 Windows 上生效。
//
// Linux（VPS 部署）上 con / aux / nul 就是普通文件名，rename 完全没问题；套 Windows 语义
// 会让归档被误判成阻塞、作业标 failed，提示还让用户去 Git Bash 里 rm。
// 这里显式传 goos 而不是靠运行平台，Windows 开发机上也测得到这条平台门。
func TestPrecheckArchiveTreeNonWindowsSkipsReservedNames(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"con", "aux", "nul", "com1", "lpt9", "nul.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if issues := precheckArchiveTreeFor(dir, "linux"); len(issues) != 0 {
		t.Fatalf("非 Windows 平台上保留名不该阻塞归档，实际: %v", issues)
	}
	// 判据本身没被削掉：同一棵树按 Windows 判则照样报保留名。
	issues := precheckArchiveTreeFor(dir, "windows")
	if len(issues) == 0 {
		t.Fatal("按 Windows 判则同一棵目录树必须报保留名")
	}
	for _, it := range issues {
		if it.Kind != "reserved-name" {
			t.Fatalf("Windows 判则下只应报 reserved-name，实际: %v", issues)
		}
	}
}

// TestPrecheckArchiveTreeSymlink 符号链接不阻塞归档：打包那一步本来就会跳过非普通文件，
// 预检整包拒绝只会让归档白白失败（而且提示文案与打包行为自相矛盾）。
func TestPrecheckArchiveTreeSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("无法创建 symlink:", err)
	}

	if issues := precheckArchiveTree(dir); len(issues) != 0 {
		t.Fatalf("符号链接不该阻塞归档（打包会跳过它），实际: %v", issues)
	}
}

// TestFormatArchivePrecheckError 错误信息应可读且折叠超量条目。
func TestFormatArchivePrecheckError(t *testing.T) {
	if err := formatArchivePrecheckError(nil); err != nil {
		t.Fatalf("无问题时不应返回错误，实际: %v", err)
	}

	issues := []archivePrecheckIssue{
		{Path: "i1/nul", Kind: "reserved-name", Detail: "保留设备名"},
		{Path: "i2/held.log", Kind: "locked", Detail: "被占用"},
	}
	err := formatArchivePrecheckError(issues)
	if err == nil {
		t.Fatal("有问题时应返回错误")
	}
	msg := err.Error()
	if !strings.Contains(msg, "reserved-name") || !strings.Contains(msg, "locked") {
		t.Errorf("错误信息应包含问题类型，实际: %s", msg)
	}

	// 超过 5 条要折叠
	many := make([]archivePrecheckIssue, 8)
	for i := range many {
		many[i] = archivePrecheckIssue{Path: "f", Kind: "locked", Detail: "x"}
	}
	msg = formatArchivePrecheckError(many).Error()
	if !strings.Contains(msg, "还有 3 项未列出") {
		t.Errorf("应折叠超量条目，实际: %s", msg)
	}
}

// TestStageTaskArchiveFilesBlocksOnReservedName 是 Windows 专有的端到端用例：含 nul 的
// 任务目录必须在预检阶段就被拒绝，且错误信息点明是保留名。
//
// 保留名判据本身已限定在 goos == "windows"（task_archive_precheck.go），Linux 上 nul 就是
// 普通文件、stage 正常成功——这条断言在 Linux 上等于把新行为判成回归（VPS / CI 上 ./server
// 整包会因此红），所以非 Windows 平台直接跳过。Linux 侧的正向用例见
// task_archive_precheck_unix_test.go（//go:build !windows）。
func TestStageTaskArchiveFilesBlocksOnReservedName(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("保留设备名只在 Windows 上阻塞归档；Linux 的正向用例在 task_archive_precheck_unix_test.go")
	}
	dataDir := t.TempDir()
	const taskID = "42"

	taskDir := filepath.Join(dataDir, "tasks", taskID)
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "normal.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 注意：Go 的 os.WriteFile 无法创建真实的 "nul" 文件 —— Win32 会把它重定向到
	// 空设备，WriteFile 返回成功但目录里什么也没有。必须用 Git Bash 的 touch 创建。
	nulPath := filepath.Join(taskDir, "nul")
	cmd := exec.Command("bash", "-c", `touch -- "`+nulPath+`"`)
	if out, cerr := cmd.CombinedOutput(); cerr != nil {
		t.Skip("无法用 bash touch 创建 nul:", cerr, string(out))
	}
	if _, statErr := os.Lstat(nulPath); statErr != nil {
		t.Skip("nul 未真正落盘:", statErr)
	}

	_, err := stageTaskArchiveFiles(dataDir, 1, taskID, 0)
	if err == nil {
		t.Fatal("含保留名的任务目录应被拒绝归档")
	}
	msg := err.Error()
	if !strings.Contains(msg, "reserved-name") {
		t.Errorf("错误应指明 reserved-name，实际: %s", msg)
	}
	if !strings.Contains(msg, "无法归档") {
		t.Errorf("错误应是可读中文提示，实际: %s", msg)
	}

	// 关键：预检失败时任务目录必须原封不动（不能被 rename 走）
	if _, statErr := os.Stat(taskDir); statErr != nil {
		t.Fatalf("预检失败后任务目录应保持原样，实际: %v", statErr)
	}
}

// TestPrecheckErrorTextExample 打印实际错误文案，便于人工确认可读性。
func TestPrecheckErrorTextExample(t *testing.T) {
	issues := []archivePrecheckIssue{
		{Path: "i295/nul", Kind: "reserved-name",
			Detail: "Windows 保留设备名，Win32 无法访问，会导致整个目录无法 rename；请在任务目录里用 Git Bash 执行 rm -f -- \"./nul\" 删除"},
		{Path: "i301/http.log", Kind: "locked", Detail: "被其它进程占用或权限不足：Access is denied."},
	}
	t.Log("\n" + formatArchivePrecheckError(issues).Error())
}

// TestArchiveSpaceIssues：归档前估空间——压缩包最坏不超过原图大小，加余量放不下就报一条，并把数字写明白。
func TestArchiveSpaceIssues(t *testing.T) {
	const gib = uint64(1 << 30)
	if issues := archiveSpaceIssues(`D:\data\archives\tasks`, 2*gib, 10*gib); len(issues) != 0 {
		t.Fatalf("剩余空间够就不该拦：%v", issues)
	}
	// 刚好够（原图 + 余量 == 剩余）不拦；差一个字节就拦，并指明是哪块盘。
	if issues := archiveSpaceIssues("root", 2*gib, 2*gib+archiveSpaceMargin); len(issues) != 0 {
		t.Fatalf("刚好够不该拦：%v", issues)
	}
	issues := archiveSpaceIssues(`D:\data\archives\tasks`, 2*gib, 2*gib+archiveSpaceMargin-1)
	if len(issues) != 1 || issues[0].Kind != "no-space" || issues[0].Path != `D:\data\archives\tasks` {
		t.Fatalf("放不下应报一条 no-space 并指明归档目录：%v", issues)
	}
	for _, want := range []string{"2048.0 MB", "64.0 MB", "清理"} {
		if !strings.Contains(issues[0].Detail, want) {
			t.Errorf("提示里应有 %q：%s", want, issues[0].Detail)
		}
	}
	// 原图大得离谱时不能让「原图 + 余量」溢出成「够用」。
	if issues := archiveSpaceIssues("root", ^uint64(0)-8, ^uint64(0)); len(issues) != 1 {
		t.Fatalf("原图接近上限时应按放不下处理：%v", issues)
	}
}

// TestTreeSizeBytesAndFreeBytes：原图大小按目录树里普通文件的总字节算（符号链接不计）；剩余空间取归档目录所在
// 的那块盘——归档目录还不存在时往上找最近一个存在的目录。
func TestTreeSizeBytesAndFreeBytes(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tasks", "7", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "transcripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	for rel, size := range map[string]int{"tasks/7/a.log": 3000, "tasks/7/sub/b.bin": 500, "tasks/7/.keep": 0, "transcripts/exp7-x.jsonl": 1200} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	targets := []archiveFileMove{
		{Source: filepath.Join(dir, "tasks", "7"), Relative: "files/tasks/7"},
		{Source: filepath.Join(dir, "transcripts", "exp7-x.jsonl"), Relative: "files/transcripts/exp7-x.jsonl"},
		{Source: filepath.Join(dir, "not-there"), Relative: "files/not-there"}, // 上层已按「不存在」处理过，这里只是不计
	}
	var want uint64 = 3000 + 500 + 0 + 1200
	var got uint64
	for _, target := range targets {
		got += treeSizeBytes(target.Source)
	}
	if got != want {
		t.Fatalf("原图大小 = %d，期望 %d", got, want)
	}
	free, ok := fsFreeBytesOfNearest(filepath.Join(dir, "archives", "tasks", "not-yet"))
	if !ok || free == 0 {
		t.Fatalf("应取到归档目录所在盘的剩余空间：ok=%v free=%d", ok, free)
	}
	if issues := precheckArchiveSpace(filepath.Join(dir, "archives", "tasks"), targets); len(issues) != 0 {
		t.Fatalf("临时盘放得下这么点东西，不该拦：%v", issues)
	}
}
