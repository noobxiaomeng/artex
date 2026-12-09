package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestFofaRawResultDirIsPlatformAware 跑 mcp/fofa_MCP/test_raw_result_dir.py（infra-mcp-k3 的用例）。
//
// 被测代码是 Python（fofa MCP），而变异核对与闸门都只认 go test：这里给那条用例加一层
// 薄包装，让 `go test ./scripts/ -run TestFofaRawResultDirIsPlatformAware` 能直接跑它。
// 用例本身钉的是「原始结果落盘目录按平台取绝对路径」——默认值曾写死 Windows 字面量，
// 在 POSIX 上 mkdir 会在 cwd 下建一个名字就是 `E:\ARTEX\data\fofa_raw` 的目录，
// 回给模型的 raw_result_file 在 POSIX 上打不开。
func TestFofaRawResultDirIsPlatformAware(t *testing.T) {
	py, err := exec.LookPath("python")
	if err != nil {
		if py, err = exec.LookPath("python3"); err != nil {
			t.Skip("本机没有 python，跳过：", err)
		}
	}
	dir := filepath.Join("..", "mcp", "fofa_MCP")
	if _, err := os.Stat(filepath.Join(dir, "test_raw_result_dir.py")); err != nil {
		t.Fatalf("找不到用例文件：%v", err)
	}
	// -B：别在被测目录里留 __pycache__（-I 会忽略 PYTHONDONTWRITEBYTECODE，只能用命令行开关）。
	cmd := exec.Command(py, "-I", "-B", "-X", "utf8", "test_raw_result_dir.py")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("test_raw_result_dir.py 失败（%v）：\n%s", err, out)
	}
}
