package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// TestDeployFilesBindLoopback 钉住「部署文件默认不对外暴露服务端口」。
func TestDeployFilesBindLoopback(t *testing.T) {
	compose, err := os.ReadFile("../docker-compose.yml")
	if err != nil {
		t.Skipf("没有 docker-compose.yml：%v", err)
	}
	text := string(compose)
	if !strings.Contains(text, `"127.0.0.1:8787:8787"`) {
		t.Errorf("docker-compose.yml 的 8787 端口没有绑回环")
	}
	if !strings.Contains(text, `"127.0.0.1:8788:8788"`) {
		t.Errorf("docker-compose.yml 的 8788 端口没有绑回环")
	}
	if strings.Contains(text, `"8787:8787"`) {
		t.Errorf("docker-compose.yml 仍含未绑回环的 8787:8787")
	}
	for _, port := range []string{"8787", "8788"} {
		matches := regexp.MustCompile(`(?m)^\s*-\s*["']?([^"':\s]+):` + port + `:` + port).FindAllStringSubmatch(text, -1)
		if len(matches) == 0 {
			t.Errorf("docker-compose.yml 缺少 %s 的端口映射", port)
		}
		for _, match := range matches {
			if match[1] != "127.0.0.1" {
				t.Errorf("docker-compose.yml 的 %s 映射到非回环地址 %q", port, match[1])
			}
		}
	}

	install, err := os.ReadFile("../install.sh")
	if err != nil {
		t.Skipf("没有 install.sh：%v", err)
	}
	itext := string(install)
	if strings.Contains(itext, "-p 5432:5432") {
		t.Errorf("install.sh 的 docker run 把 5432 对全网发布")
	}
	if !strings.Contains(itext, "-p 127.0.0.1:5432:5432") {
		t.Errorf("install.sh 没有绑回环的 5432 端口映射")
	}
}

// TestInstallLocalSetsUmask 钉住「本机安装时配置文件权限不取决于调用者的 umask」。
// 不只检查「有 umask 077 这行字」，还要检查它在 write_config_json 之前生效。
func TestInstallLocalSetsUmask(t *testing.T) {
	install, err := os.ReadFile("../install.sh")
	if err != nil {
		t.Skipf("没有 install.sh：%v", err)
	}
	text := string(install)
	start := strings.Index(text, "install_local(){")
	if start < 0 {
		t.Skip("找不到 install_local")
	}
	body := text[start:]
	if end := strings.Index(body, "\n}\n"); end > 0 {
		body = body[:end]
	}
	lines := strings.Split(body, "\n")
	umaskLine, writeLine, restoreLine := -1, -1, -1
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "umask 077" {
			umaskLine = i
		}
		if strings.HasPrefix(trim, "write_config_json config.json") {
			writeLine = i
		}
		if trim == `umask "$old_umask"` {
			restoreLine = i
		}
	}
	if umaskLine < 0 || writeLine < 0 || umaskLine > writeLine {
		t.Fatalf("install_local 必须在写配置前设置非注释的 umask 077")
	}
	if restoreLine < 0 {
		t.Fatal("install_local 没有恢复调用者的 umask")
	}
	if build := strings.Index(body, "go build"); build >= 0 && strings.Index(body[:build], `umask "$old_umask"`) < 0 {
		t.Error("构建产物不应继承配置文件的 077 umask")
	}
}

func TestWriteConfigTightensExistingPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX 权限位在 Windows 的 MSYS 语义不同；Linux 闸门真跑此用例")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("没有 bash")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	script := "source " + strconvQuote(filepath.Join(dir, "../install.sh")) + "\n" +
		"umask 022\nwrite_config_json " + strconvQuote(path) + " 127.0.0.1 5432 artex probe-only artex disable\n" +
		"test \"$(stat -c %a " + strconvQuote(path) + ")\" = 600\n"
	// 用仓库根的绝对路径 source；本用例不读取任何现有配置。
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	script = strings.Replace(script, strconvQuote(filepath.Join(dir, "../install.sh")), strconvQuote(filepath.Join(root, "install.sh")), 1)
	cmd := exec.Command(bash, "-c", script)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("存量配置的权限未收紧或调用失败：%v\n%s", err, out)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("config.json 权限为 %04o，应不为其它用户开放", info.Mode().Perm())
	}
}

func strconvQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// TestExampleConfigNoHardcodedSkillDir 钉住「示例配置不写死技能目录与端口」。
// 解析 JSON 验证，不只做字符串匹配。
func TestExampleConfigNoHardcodedSkillDir(t *testing.T) {
	data, err := os.ReadFile("../config.example.json")
	if err != nil {
		t.Skipf("没有 config.example.json：%v", err)
	}
	var cfg struct {
		Database struct {
			Port int `json:"port"`
		} `json:"database"`
		SkillDir string `json:"skill_dir"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("config.example.json 不是合法 JSON：%v", err)
	}
	if cfg.SkillDir != "" {
		t.Errorf("skill_dir 写死了路径：%q（应为空字符串，用默认）", cfg.SkillDir)
	}
	if cfg.Database.Port != 5432 {
		t.Errorf("database.port = %d，期望 5432", cfg.Database.Port)
	}
}

// TestReadmeNoBlindCopy 钉住「README 不再让用户原样复制示例配置」。
func TestReadmeNoBlindCopy(t *testing.T) {
	data, err := os.ReadFile("../README.md")
	if err != nil {
		t.Skipf("没有 README.md：%v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if regexp.MustCompile(`\bcp\b.*config\.example\.json.*config\.json`).MatchString(line) {
			if !strings.Contains(line, "核对") && !strings.Contains(line, "修改") && !strings.Contains(line, "按部署") {
				t.Errorf("README 仍让用户原样复制示例配置：%s", strings.TrimSpace(line))
			}
		}
	}
	if !strings.Contains(string(data), "默认只发布到本机") || !strings.Contains(string(data), "Basic Auth") {
		t.Error("README 的 compose 说明必须写明回环绑定与对外访问前先启用 Basic Auth")
	}
}
