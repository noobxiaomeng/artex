package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestResetPasswordHelpOnlyPrintsCommentBlock 钉住 reset-password.sh 的 -h：
// usage() 曾用 `sed -n '2,40p'`，而头注释实际止于第 25 行——:26 的 `set -euo pipefail`、
// :28-38 的 PASS_KEY/BCRYPT_COST/MODE… 赋值、:40 的 die() 全部原样进了帮助，既难看
// 又让人误以为这些是配置项。这里钉住：帮助只含注释块，不含任何源码行。
func TestResetPasswordHelpOnlyPrintsCommentBlock(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("本机没有 bash，跳过：", err)
	}
	cmd := exec.Command(bash, "reset-password.sh", "-h")
	cmd.Dir = ".."
	cmd.Env = append(os.Environ(), "ARTEX_LANG=zh-CN")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("-h 应正常退出（退出码 0）：%v\n%s", err, out)
	}
	help := string(out)

	// 帮助必须保留真正的内容（不能靠「什么都不打印」蒙混过关）。
	for _, want := range []string{"ARTEX 管理员密码重置脚本", "用法示例：", "--dsn", "安全：新密码经环境变量"} {
		if !strings.Contains(help, want) {
			t.Fatalf("帮助里缺 %q：\n%s", want, help)
		}
	}
	// 源码行一条都不能漏进来。
	for _, leak := range []string{
		"set -euo pipefail",
		`PASS_KEY="auth.password_hash"`,
		"BCRYPT_COST=",
		`MODE=""`,
		`ASSUME_YES=0`,
		"die() {",
		"usage() {",
	} {
		if strings.Contains(help, leak) {
			t.Fatalf("帮助里漏出了源码行 %q：\n%s", leak, help)
		}
	}
}
