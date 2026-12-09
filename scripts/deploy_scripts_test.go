package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 两个部署脚本的行为钉子：reset-password.sh 的 docker 模式不能把 .env 当 shell 脚本
// source（口令里的 $ 会被展开、.env 里的任意行会被执行）；go-check.sh 必须强制
// -mod=readonly（本机 go env GOFLAGS=-mod=mod，裸跑会静默改写 go.mod/go.sum）。
//
// 两个用例都用 stub 挡住真实命令（docker / go），只验证脚本自己的行为；
// 没有 bash 的环境跳过。

func requireBash(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("没有 bash，跳过 shell 脚本用例")
	}
}

func writeStub(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// resetDockerEnv 在临时目录里跑一次 reset-password.sh -m docker，返回 stub 记录的
// 每行输出（PGPASSWORD / 目标用户与库）。envContent 是 .env 的内容（空串 = 不建 .env）。
// 显式清掉宿主继承的 POSTGRES_* / PGPASSWORD / USER，避免本机环境影响断言。
func resetDockerEnv(t *testing.T, envContent string) ([]string, string) {
	t.Helper()
	work := t.TempDir()
	bin := filepath.Join(work, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	dump := filepath.Join(work, "dump.txt")
	writeStub(t, bin, "docker", `#!/usr/bin/env bash
if [ "$1" = "compose" ] && [ "$2" = "version" ]; then exit 0; fi
printf 'PGPASSWORD=%s\n' "${PGPASSWORD-unset}" >> "$B09_DUMP"
printf 'TARGET=%s\n' "$*" >> "$B09_DUMP"
cat > /dev/null
exit 0
`)
	if envContent != "" {
		if err := os.WriteFile(filepath.Join(work, ".env"), []byte(envContent), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(work, "docker-compose.yml"), []byte("services: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs(filepath.Join("..", "reset-password.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", script, "-m", "docker", "-y", "-p", "NewPass!")
	cmd.Dir = work
	var keep []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB", "PGPASSWORD", "USER", "DBNAME":
			continue
		}
		keep = append(keep, kv)
	}
	cmd.Env = append(keep, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "B09_DUMP="+dump)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("脚本失败：%v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(work, "MARKER")); err == nil {
		t.Fatal(".env 里的命令被执行了（MARKER 被创建）")
	}
	raw, err := os.ReadFile(dump)
	if err != nil {
		t.Fatalf("stub 没有记录调用：%v", err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n"), string(out)
}

// reset-password.sh -m docker：.env 里的 `touch MARKER` 不能被执行，
// 口令里的 $ 不能被展开成别的值。
func TestResetPasswordDockerDoesNotSourceEnv(t *testing.T) {
	requireBash(t)
	lines, _ := resetDockerEnv(t, "POSTGRES_USER=artex\nPOSTGRES_DB=artexdb\nPOSTGRES_PASSWORD=pa$$word\ntouch MARKER\n")
	if got := lines[0]; got != "PGPASSWORD=pa$$word" {
		t.Fatalf("口令被展开/改写：%q，want PGPASSWORD=pa$$word", got)
	}
}

// .env 用 `export KEY=value` 前缀或带行内注释时，取到的值必须与 docker compose
// 自己的 .env 解析一致；取不到就退回 compose 默认 artex——静默连错库是原发现明确
// 排除掉的风险，所以这两种写法都要按 compose 的读法解析出来。
func TestResetPasswordDockerEnvFormats(t *testing.T) {
	requireBash(t)
	cases := []struct {
		name, env, wantUser, wantDB, wantPass string
	}{
		{"export prefix", "export POSTGRES_USER=appuser\nexport POSTGRES_DB=appdb\nexport POSTGRES_PASSWORD=s3cret\n", "appuser", "appdb", "s3cret"},
		{"inline comment", "POSTGRES_USER=appuser # prod note\nPOSTGRES_DB=appdb\nPOSTGRES_PASSWORD=abc # prod note\n", "appuser", "appdb", "abc"},
		{"quoted", "POSTGRES_USER=\"appuser\"\nPOSTGRES_DB='appdb'\nPOSTGRES_PASSWORD=\"a b c\"\n", "appuser", "appdb", "a b c"},
		// 引号 + 行内注释：docker compose 对 `KEY="val" # c` 的结果是 `val`
		// （去注释与去成对引号各自独立处理）。只在「未加引号」时去注释、
		// 只在「整串首尾都是引号」时才剥引号的实现会把引号留进值里。
		{"quoted with comment", "POSTGRES_USER=\"appuser\" # note\nPOSTGRES_DB='appdb' # db note\nPOSTGRES_PASSWORD=\"abc\" # prod note\n", "appuser", "appdb", "abc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lines, out := resetDockerEnv(t, tc.env)
			if got := lines[0]; got != "PGPASSWORD="+tc.wantPass {
				t.Fatalf("%s：%q，want PGPASSWORD=%s（输出：%s）", tc.name, got, tc.wantPass, out)
			}
			target := lines[1]
			if !strings.Contains(target, "-U "+tc.wantUser+" ") || !strings.Contains(target, "-d "+tc.wantDB) {
				t.Fatalf("%s：目标用户/库不对：%q，want -U %s -d %s", tc.name, target, tc.wantUser, tc.wantDB)
			}
		})
	}
}

// .env 里读不到口令时不能静默：要么报错，要么至少明确告警——静默回退到 artex 会把
// 管理员密码重置到错的库上。
func TestResetPasswordDockerWarnsWhenPasswordMissing(t *testing.T) {
	requireBash(t)
	lines, out := resetDockerEnv(t, "POSTGRES_USER=appuser\nPOSTGRES_DB=appdb\n")
	if got := lines[0]; got != "PGPASSWORD=unset" {
		t.Fatalf(".env 没有口令时不该凭空设 PGPASSWORD：%q", got)
	}
	if !strings.Contains(out, "没有可读的 POSTGRES_PASSWORD") && !strings.Contains(out, "No readable POSTGRES_PASSWORD") {
		t.Fatalf("取不到口令时必须告警，实际输出：%s", out)
	}
}

// go-check.sh 的 build / vet / test 三处都必须带 -mod=readonly。
func TestGoCheckScriptForcesReadonlyMod(t *testing.T) {
	requireBash(t)
	work := t.TempDir()
	bin := filepath.Join(work, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	dump := filepath.Join(work, "go-calls.txt")
	writeStub(t, bin, "go", `#!/usr/bin/env bash
printf 'GOFLAGS=%s ARGS=%s\n' "${GOFLAGS-}" "$*" >> "$B09_DUMP"
exit 0
`)
	script, err := filepath.Abs(filepath.Join("..", "scripts", "go-check.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", script)
	cmd.Dir = work
	// 故意给一个不带 readonly 的 GOFLAGS，模拟本机 GOFLAGS=-mod=mod。
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"B09_DUMP="+dump, "GOFLAGS=-mod=mod")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("脚本失败：%v\n%s", err, out)
	}
	raw, err := os.ReadFile(dump)
	if err != nil {
		t.Fatalf("stub 没有记录 go 调用：%v", err)
	}
	calls := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(calls) != 3 {
		t.Fatalf("应调用 go 三次（build/vet/test），实际 %d：%v", len(calls), calls)
	}
	for _, call := range calls {
		// go 取最后一个 -mod 开关：readonly 必须排在继承来的 -mod=mod 之后才生效。
		if i := strings.LastIndex(call, "-mod="); i < 0 || !strings.HasPrefix(call[i:], "-mod=readonly") {
			t.Fatalf("这次 go 调用生效的 -mod 不是 readonly：%q（全部：%v）", call, calls)
		}
	}
}
