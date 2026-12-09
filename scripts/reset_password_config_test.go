package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// reset-password.sh 的 local 模式：从 config.json 读连接信息时不能静默退出。
//
// 老实现里 apply_config_fields 的七个分支写成 `[[ -z "$X" ]] && X="$val"`，条件不成立时
// 整条返回 1。config.json 里 sslmode 是最后一个字段，所以调用方显式给了 --sslmode 时，
// 最后一次循环体返回 1 → 函数返回 1 → set -e 让脚本在 psql 之前退出 1：库里一个字节没写，
// 终端只有两行 info，既无报错也无成功提示。这里用 stub 的 psql 挡住真实数据库，只验证
// 脚本自己的行为：显式 --sslmode 时必须跑到 psql、退出 0、打成功提示，且 config 的
// 其余字段与显式的 sslmode 都生效。
//
// 没有 bash 的环境跳过。helper 名字带前缀，避免和别的脚本用例重名。

func resetPasswordBash(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("没有 bash，跳过 shell 脚本用例")
	}
}

// resetPasswordStub 造一个只记录调用与环境变量的假 psql，返回 bin 目录与记录文件路径。
func resetPasswordStub(t *testing.T, work string) (binDir, dump string) {
	t.Helper()
	binDir = filepath.Join(work, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dump = filepath.Join(work, "psql-calls.txt")
	body := `#!/usr/bin/env bash
printf 'PGPASSWORD=%s PGSSLMODE=%s ARGS=%s\n' "${PGPASSWORD-unset}" "${PGSSLMODE-unset}" "$*" >> "$RP_DUMP"
cat > /dev/null
exit 0
`
	if err := os.WriteFile(filepath.Join(binDir, "psql"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return binDir, dump
}

func TestResetPasswordLocalConfigDoesNotExitEarly(t *testing.T) {
	resetPasswordBash(t)
	work := t.TempDir()
	binDir, dump := resetPasswordStub(t, work)
	// 字段顺序与 read_config_json 的输出一致：sslmode 在最后。
	cfg := `{
  "database": {
    "host": "127.0.0.1",
    "port": 5433,
    "user": "fixture_user",
    "password": "fixture_pw",
    "dbname": "fixture_db",
    "sslmode": "disable"
  }
}
`
	if err := os.WriteFile(filepath.Join(work, "config.json"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	script, err := filepath.Abs(filepath.Join("..", "reset-password.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", script, "-m", "local", "-y", "-p", "NewPass!", "--config", "config.json", "--sslmode", "require")
	cmd.Dir = work
	// ARTEX_PG_DSN 的优先级高于 config.json（脚本就是这么设计的）：测试跑在强制连隔离库的
	// 包装脚本下，这个变量一定在场，不清掉就走不到读 config 的分支。
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "ARTEX_PG_DSN=") {
			continue
		}
		env = append(env, kv)
	}
	cmd.Env = append(env,
		"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"), "RP_DUMP="+dump)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("显式 --sslmode 时脚本不该失败（老实现会在 psql 之前静默退出 1）：%v\n%s", err, out)
	}
	raw, err := os.ReadFile(dump)
	if err != nil {
		t.Fatalf("显式 --sslmode 时没有调用 psql：%v\n%s", err, out)
	}
	line := string(raw)
	if !strings.Contains(line, "PGPASSWORD=fixture_pw") || !strings.Contains(line, "PGSSLMODE=require") {
		t.Fatalf("config 的 password 与显式 sslmode 应生效：%q", line)
	}
	if !strings.Contains(line, "-U fixture_user") || !strings.Contains(line, "-d fixture_db") || !strings.Contains(line, "-p 5433") {
		t.Fatalf("config 的 user/dbname/port 应生效：%q", line)
	}
	if !strings.Contains(string(out), "已重置") && !strings.Contains(string(out), "password reset") {
		t.Fatalf("成功时应打成功提示：%s", out)
	}
}
