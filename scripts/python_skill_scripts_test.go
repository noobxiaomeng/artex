package main

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// 两个 skill 里的 Python 脚本没有 Go 包可挂用例，但它们的判定逻辑（base64 分组、
// routeMap 解析）正是审计里出过缺陷的地方。这里用 go test 把它们自带的 unittest
// 跑一遍，让它们和其余包一样进定向测试与变异检查；没有 python3 的环境跳过。
//
// 用例本身在同目录：skills/web-fingerprint-fofa/test_scan_hardcoded.py、
// skills/api-recon/scripts/test_api_recon_scripts.py。
func TestPythonSkillScripts(t *testing.T) {
	python := ""
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			python = p
			break
		}
	}
	if python == "" {
		t.Skip("python3 unavailable")
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	suites := []struct {
		name string
		dir  string
	}{
		{"scan_hardcoded", filepath.Join(root, "skills", "web-fingerprint-fofa")},
		{"api_recon_scripts", filepath.Join(root, "skills", "api-recon", "scripts")},
	}
	for _, s := range suites {
		t.Run(s.name, func(t *testing.T) {
			cmd := exec.Command(python, "-I", "-m", "unittest", "discover", "-s", s.dir, "-p", "test_*.py")
			cmd.Dir = root
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s 的 python 用例没过：%v\n%s", s.name, err, out)
			}
		})
	}
}
