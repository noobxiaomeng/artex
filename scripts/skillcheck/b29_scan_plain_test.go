// 本文件把 skills/web-fingerprint-fofa/scan_hardcoded.py 的「\uXXXX 转义组」钉住：
// console.log（组1）与注释版权/署名（组4）必须跑在 unescape 后的 plain 文本上，
// 否则页面里以 \uXXXX 转义写的中文会整条漏报或只剩不可读的字面转义。
// 用例真的 fork python 跑脚本（本机无 python3/python 时跳过），不连网、不连数据库。
package skillcheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// b29RepoSkillsDir 返回副本的 skills/ 目录（scripts/skillcheck -> scripts -> 根 -> skills）。
// 名字带 b29 前缀，避免与同包里别的用例的辅助函数重名。
func b29RepoSkillsDir(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, "skills")
}

func b29Python(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	t.Skip("本机没有 python3 / python，跳过脚本端到端用例")
	return ""
}

// TestScanHardcodedConsoleAndCommentsUseUnescapedText 造一个把中文写成 \uXXXX 的页面，
// 跑真脚本，断言 [1] console.log 与 [4] 注释两组抓到的是还原后的中文，而不是字面转义。
func TestScanHardcodedConsoleAndCommentsUseUnescapedText(t *testing.T) {
	interp := b29Python(t)
	script := filepath.Join(b29RepoSkillsDir(t), "web-fingerprint-fofa", "scan_hardcoded.py")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("找不到 scan_hardcoded.py：%v", err)
	}

	// 页面用字面 \uXXXX（一层反斜杠）写中文：console.log 里写「这是控制台」、注释里写「版权声明」。
	// 用 Go 原始串保证文件里落的是单个反斜杠，不是被转义成多反斜杠。
	html := `<html><head><script>console.log("\u8fd9\u662f\u63a7\u5236\u53f0");</script>` +
		`<style>/* \u7248\u6743\u58f0\u660e */</style></head></html>`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(html), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "scan.txt")
	cmd := exec.Command(interp, "-I", "-X", "utf8", script, dir, "--out", out)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("scan_hardcoded.py 跑挂了：%v\n%s", err, b)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	report := string(raw)

	consoleSec := b29Section(report, "## [1]", "## [2]")
	if !strings.Contains(consoleSec, "这是控制台") {
		t.Fatalf("组1 console.log 没抓到 unescape 后的中文（应在 raw 上跑漏了）：\n%s", consoleSec)
	}
	commentSec := b29Section(report, "## [4]", "## [5a]")
	if !strings.Contains(commentSec, "版权声明") {
		t.Fatalf("组4 注释没抓到 unescape 后的中文（应在 raw 上跑漏了）：\n%s", commentSec)
	}
	// 反向校验：报告里不应出现字面 \uXXXX 转义（说明确实走了 plain）。
	if strings.Contains(report, `\u8fd9`) || strings.Contains(report, `\u7248`) {
		t.Fatalf("报告里还残留字面 \\uXXXX 转义，说明这几组没有用 unescape 后的文本：\n%s", report)
	}
}

// b29Section 截出 from...to 之间的那段（不含边界行），方便按组断言。
func b29Section(report, from, to string) string {
	i := strings.Index(report, from)
	if i < 0 {
		return ""
	}
	i += len(from)
	j := strings.Index(report[i:], to)
	if j < 0 {
		return report[i:]
	}
	return report[i : i+j]
}
