package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// repoRoot 是本包测试看仓库根目录（config/ 的上一级）。
func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "install.sh")); err != nil {
		t.Skipf("找不到 install.sh（%v），跳过部署脚本用例", err)
	}
	return root
}

// runInstallHelper 在临时目录里 source 仓库根的 install.sh（只取函数定义，不跑菜单），
// 执行 snippet 并返回合并输出。
//
// install.sh 底部的菜单分发只在「被直接执行」时跑（BASH_SOURCE 判据），所以 source
// 是安全的；这也是这个用例能存在的前提。
func runInstallHelper(t *testing.T, dir, script string, snippet string) (string, error) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("没有 bash，跳过部署脚本用例")
	}
	full := "set -euo pipefail\ncd " + shellQuote(dir) + "\nsource " + shellQuote(filepath.Join(repoRoot(t), "install.sh")) + "\n" + snippet + "\n"
	cmd := exec.Command(bash, "-c", full)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// TestInstallScriptEnvSetKeepsUserValue 钉住 .env 写入口径：口令里带 & | \ 时
// 整行重写必须逐字节原样落盘。旧实现用 `sed -i "s|^POSTGRES_PASSWORD=.*|...=${pw}|"`：
// 含 | 时 sed 报错（set -e 让首装中止）、含 & 时替换串里的 & 展开成「匹配到的旧行」，
// 值变成「旧行+口令」。
func TestInstallScriptEnvSetKeepsUserValue(t *testing.T) {
	dir := t.TempDir()
	env := filepath.Join(dir, ".env")
	if err := os.WriteFile(env, []byte("POSTGRES_USER=artex\nPOSTGRES_PASSWORD=change-me-please\nARTEX_TAG=latest\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 口令里的 & 与 | 正是 sed 替换串的破坏字符：| 让 sed 报错（首装中止），
	// & 让替换串展开成「匹配到的旧行」（值变成「旧行+口令」）。
	pw := `p&ss|w0rd%1@x`
	// 走首装真正用的那条写入路径（write_env_credentials），不是只测底下的 env_set。
	out, err := runInstallHelper(t, dir, "", "write_env_credentials "+shellQuote(pw)+" ''")
	if err != nil {
		t.Fatalf("write_env_credentials 失败：%v\n%s", err, out)
	}
	got, err := os.ReadFile(env)
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	if !strings.Contains(text, "POSTGRES_PASSWORD="+pw+"\n") {
		t.Fatalf(".env 里的口令不是原样写入：\n%s", text)
	}
	if strings.Contains(text, "change-me-please") {
		t.Fatalf(".env 里的旧口令行没被替换掉：\n%s", text)
	}
	if !strings.Contains(text, "POSTGRES_USER=artex\n") || !strings.Contains(text, "ARTEX_TAG=latest\n") {
		t.Fatalf("其它行不该被改动：\n%s", text)
	}
	if !strings.Contains(text, "ANTHROPIC_API_KEY=\n") {
		t.Fatalf("空值也要写成 KEY= 形态：\n%s", text)
	}
}

// TestInstallScriptConfigJSONIsValid 钉住 config.json 的写法：口令里的 " 与 \ 必须被
// JSON 转义，端口必须是裸数字。旧实现用未加引号的 heredoc 直接插值：含 " 或 \ 时文件非法
// （启动 log.Fatalf），\b 被 shell 解释成退格（口令被静默改写）。
func TestInstallScriptConfigJSONIsValid(t *testing.T) {
	dir := t.TempDir()
	pw := `p"a\ss` + "\x08" + `word`
	snippet := "write_config_json config.json 127.0.0.1 5432 artex " + shellQuote(pw) + " artex disable"
	out, err := runInstallHelper(t, dir, "", snippet)
	if err != nil {
		t.Fatalf("write_config_json 失败：%v\n%s", err, out)
	}
	cfgPath := filepath.Join(dir, "config.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	// 用真正的加载器读一遍：写坏了 LoadChecked 必须报错。
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_CONFIG", cfgPath)
	cfg, err := LoadChecked()
	if err != nil {
		t.Fatalf("生成的 config.json 解析失败：%v\n%s", err, raw)
	}
	if cfg.Database.Password != pw {
		t.Fatalf("口令被改写了：got %q want %q", cfg.Database.Password, pw)
	}
	if cfg.Database.Port != 5432 {
		t.Fatalf("端口应为裸数字 5432，得到 %d\n%s", cfg.Database.Port, raw)
	}
}

// TestInstallScriptRejectsBadPortAndPassword 钉住入口校验：端口不是数字、口令含
// .env 存不住的字符时必须明确报错（die），不能静默写坏。
func TestInstallScriptRejectsBadPortAndPassword(t *testing.T) {
	dir := t.TempDir()
	if out, err := runInstallHelper(t, dir, "", "write_config_json config.json h notaport u p d disable"); err == nil {
		t.Fatalf("端口不是数字时应失败：\n%s", out)
	}
	if out, err := runInstallHelper(t, dir, "", `check_env_password 'has space'`); err == nil {
		t.Fatalf("含空格的口令应被拒绝：\n%s", out)
	}
	if out, err := runInstallHelper(t, dir, "", `check_env_password 'has$dollar'`); err == nil {
		t.Fatalf("含 $ 的口令应被拒绝：\n%s", out)
	}
	if out, err := runInstallHelper(t, dir, "", `check_env_password 'ok-Pass_1'`); err != nil {
		t.Fatalf("正常口令不该被拒：%v\n%s", err, out)
	}
}

// TestInstallScriptReusesCrlfAndQuotedEnv 钉住「沿用已存在的 .env」这条文档路径：Windows 上
// .env.example 以 CRLF 检出（本机 core.autocrlf=true），compose 也接受
// POSTGRES_PASSWORD='Passw0rd1' 这种引号写法。env_get 取值时不剥尾 \r / 成对引号的话，
// 合法口令会被 check_env_password 判成「含空白或非 ASCII」而 die，安装直接中止——而报错文案
// 恰恰叫用户「手工编辑 .env 并自行加引号」，文案与判据自相矛盾。
func TestInstallScriptReusesCrlfAndQuotedEnv(t *testing.T) {
	cases := []struct {
		name string
		env  string
	}{
		{"CRLF 行尾", "POSTGRES_USER=artex\r\nPOSTGRES_PASSWORD=Passw0rd1\r\n"},
		{"单引号", "POSTGRES_USER=artex\nPOSTGRES_PASSWORD='Passw0rd1'\n"},
		{"双引号 + CRLF", "POSTGRES_USER=artex\r\nPOSTGRES_PASSWORD=\"Passw0rd1\"\r\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(c.env), 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := runInstallHelper(t, dir, "", "reuse_env_credentials"); err != nil {
				t.Fatalf("合法的已有 .env 不该被拒：%v\n%s", err, out)
			}
		})
	}

	// 占位值仍要拦（这次校验存在的理由）。
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("POSTGRES_PASSWORD=change-me-please\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runInstallHelper(t, dir, "", "reuse_env_credentials"); err == nil {
		t.Fatalf("占位口令应被拒（CRLF 行尾也不该让它漏过）：\n%s", out)
	}
}

// TestInstallScriptGuardsStdinExecution 钉住 stdin 执行形态：`bash < install.sh` / `cat install.sh | bash`
// 下 BASH_SOURCE[0] 为空、$0 是 bash，只用 `[ "${BASH_SOURCE[0]}" = "$0" ]` 判「直接执行」会让
// 整个菜单块被跳过——脚本什么都不做、返回 0，用户得到「成功」的假象。
//
// 这里做静态核对而不真跑：`bash < script` 时 read 与 bash 争同一个 stdin，行为不可控（真跑
// 还可能落到 install_docker）。判据是两处守卫都带上「空 BASH_SOURCE 也算直接执行」。
func TestInstallScriptGuardsStdinExecution(t *testing.T) {
	for _, script := range []string{"install.sh", "update.sh"} {
		t.Run(script, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(repoRoot(t), script))
			if err != nil {
				t.Fatal(err)
			}
			text := string(raw)
			guard := `[ -z "${BASH_SOURCE[0]:-}" ] || [ "${BASH_SOURCE[0]:-}" = "$0" ]`
			if n := strings.Count(text, guard); n != 2 {
				t.Fatalf("%s 应有两处守卫（开头切目录 + 末尾跑菜单）都处理空 BASH_SOURCE，实际命中 %d 处", script, n)
			}
			// Both direct-execution guards must protect the entrypoint; menu
			// labels and separators are presentation details, not this contract.
			entry := strings.LastIndex(text, guard)
			if entry < 0 || !strings.Contains(text[entry:], "echo \"==============================\"") {
				t.Fatalf("%s 的菜单块没有被守卫包住", script)
			}
			// 脚本仍然语法正确。
			bash, err := exec.LookPath("bash")
			if err != nil {
				return
			}
			if out, err := exec.Command(bash, "-n", filepath.Join(repoRoot(t), script)).CombinedOutput(); err != nil {
				t.Fatalf("%s 语法检查失败：%v\n%s", script, err, out)
			}
		})
	}
}

// TestInstallScriptEnvSetRewritesAllDuplicateKeys 钉住「同名行全部替换」：.env 里出现两条
// POSTGRES_PASSWORD 时只改第一条会留下旧值，实际生效的值取决于读 .env 的一方取哪一条——
// 正是本轮要消灭的「值被静默写成别的」。基底用 sed 是逐行替换。
func TestInstallScriptEnvSetRewritesAllDuplicateKeys(t *testing.T) {
	dir := t.TempDir()
	env := filepath.Join(dir, ".env")
	if err := os.WriteFile(env, []byte("POSTGRES_PASSWORD=old1\nPOSTGRES_USER=artex\nPOSTGRES_PASSWORD=old2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runInstallHelper(t, dir, "", "env_set .env POSTGRES_PASSWORD newvalue"); err != nil {
		t.Fatalf("env_set 失败：%v\n%s", err, out)
	}
	got, err := os.ReadFile(env)
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	if strings.Contains(text, "old1") || strings.Contains(text, "old2") {
		t.Fatalf("同名键应全部替换，仍有旧值残留：\n%s", text)
	}
	if n := strings.Count(text, "POSTGRES_PASSWORD=newvalue\n"); n != 2 {
		t.Fatalf("两条同名键都应改成新值，实际 %d 条：\n%s", n, text)
	}
	if !strings.Contains(text, "POSTGRES_USER=artex\n") {
		t.Fatalf("其它键不该被改动：\n%s", text)
	}
}

// TestInstallScriptRejectsLeadingZeroPortAndBadKey 钉住两处入口校验：
//   - 端口前导零（05432）通过数字与范围校验，但写进 config.json 就是非法 JSON；
//   - ANTHROPIC_API_KEY 含 $ / # / 空格时会被 compose 的 .env 解析改写，与口令同一类问题。
func TestInstallScriptRejectsLeadingZeroPortAndBadKey(t *testing.T) {
	dir := t.TempDir()
	// 直接钉 check_port 本身：走 write_config_json 的话，python3/jq 的回读解析也会拦住
	// `"port": 05432`，那样用例就测不到「端口校验」这一层（无 python3/jq 时只剩 warn）。
	if out, err := runInstallHelper(t, dir, "", "check_port 05432"); err == nil {
		t.Fatalf("前导零端口应被 check_port 拒绝：\n%s", out)
	}
	if out, err := runInstallHelper(t, dir, "", "check_port 080"); err == nil {
		t.Fatalf("前导零端口 080 应被 check_port 拒绝：\n%s", out)
	}
	for _, okPort := range []string{"1", "5432", "65535"} {
		if out, err := runInstallHelper(t, dir, "", "check_port "+okPort); err != nil {
			t.Fatalf("正常端口 %s 不该被拒：%v\n%s", okPort, err, out)
		}
	}
	if out, err := runInstallHelper(t, dir, "", "write_config_json config.json h 05432 u p d disable"); err == nil {
		t.Fatalf("前导零端口应被拒：\n%s", out)
	}
	if out, err := runInstallHelper(t, dir, "", "write_config_json config.json h 5432 u p d disable"); err != nil {
		t.Fatalf("正常端口不该被拒：%v\n%s", err, out)
	}
	if out, err := runInstallHelper(t, dir, "", "write_env_credentials 'ok-Pass_1' 'sk-with$dollar'"); err == nil {
		t.Fatalf("含 $ 的 ANTHROPIC_API_KEY 应被拒：\n%s", out)
	}
	if out, err := runInstallHelper(t, dir, "", "write_env_credentials 'ok-Pass_1' 'sk with space'"); err == nil {
		t.Fatalf("含空格的 ANTHROPIC_API_KEY 应被拒：\n%s", out)
	}
	if out, err := runInstallHelper(t, dir, "", "write_env_credentials 'ok-Pass_1' 'sk-ant-ok_1'"); err != nil {
		t.Fatalf("正常密钥不该被拒：%v\n%s", err, out)
	}
}

// TestUpdateScriptTagRewriteKeepsValue 钉住 update.sh 的 ARTEX_TAG 写入口径：同样不用 sed。
// 旧实现 `sed -i.bak "s|^ARTEX_TAG=.*|ARTEX_TAG=${tag}|"`：tag 含 | 时 sed 报错、含 & 时
// 替换串展开成「旧行+tag」。
func TestUpdateScriptTagRewriteKeepsValue(t *testing.T) {
	dir := t.TempDir()
	env := filepath.Join(dir, ".env")
	if err := os.WriteFile(env, []byte("ARTEX_IMAGE=ruoji6/artex\nARTEX_TAG=latest\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("没有 bash，跳过部署脚本用例")
	}
	tag := "v0.3|1&x"
	script := "set -euo pipefail\ncd " + shellQuote(dir) + "\nsource " +
		shellQuote(filepath.Join(repoRoot(t), "update.sh")) + "\nenv_set ARTEX_TAG " + shellQuote(tag) + " .env\n"
	out, err := exec.Command(bash, "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("update.sh 的 env_set 失败：%v\n%s", err, out)
	}
	got, err := os.ReadFile(env)
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	if !strings.Contains(text, "ARTEX_TAG="+tag+"\n") {
		t.Fatalf("ARTEX_TAG 不是原样写入：\n%s", text)
	}
	if strings.Contains(text, "ARTEX_TAG=latest") {
		t.Fatalf("旧的 ARTEX_TAG 行没被替换掉：\n%s", text)
	}
	if !strings.Contains(text, "ARTEX_IMAGE=ruoji6/artex\n") {
		t.Fatalf("其它行不该被改动：\n%s", text)
	}
}

// TestComposeDSNCarriesNoPassword 钉住 docker-compose.yml 的连接串口径：口令不再拼进
// postgres:// URL（compose 的变量替换不做百分号编码，含 / ? # @ : % 空格时解析失败或被
// 解码成别的口令），改由 PGPASSWORD 交给 pgx。这里同时实测 pgx 确实从环境变量取口令。
func TestComposeDSNCarriesNoPassword(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "://${POSTGRES_USER:-artex}:${POSTGRES_PASSWORD}@") {
		t.Fatalf("compose 的 DSN 仍把口令拼进 URL:\n%s", text)
	}
	if !strings.Contains(text, "PGPASSWORD: ${POSTGRES_PASSWORD}") {
		t.Fatalf("compose 应通过 PGPASSWORD 传口令:\n%s", text)
	}

	// 实测：无口令的 DSN + PGPASSWORD（含 URL 保留字符）解析出来的口令是原值。
	pw := "p@ss/w:rd?x#y%z w&v=1"
	t.Setenv("PGPASSWORD", pw)
	cfg, err := pgx.ParseConfig("postgres://artex@postgres:5432/artex?sslmode=disable")
	if err != nil {
		t.Fatalf("解析 DSN 失败：%v", err)
	}
	if cfg.Password != pw {
		t.Fatalf("pgx 没从 PGPASSWORD 取到原值口令：got %q want %q", cfg.Password, pw)
	}
	if cfg.Host != "postgres" || cfg.Database != "artex" || cfg.User != "artex" {
		t.Fatalf("host/db/user 解析错：%s/%s/%s", cfg.Host, cfg.Database, cfg.User)
	}
}

// TestLoadCheckedDistinguishesBrokenFile 钉住 config.Load 的口径：文件不存在 → 零值 + nil；
// 文件在但 JSON 坏了 → 报错（带上解析错误），而不是静默当成「没配置」。
func TestLoadCheckedDistinguishesBrokenFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARTEX_PG_DSN", "")

	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "missing.json"))
	if _, err := LoadChecked(); err != nil {
		t.Fatalf("文件不存在不该报错：%v", err)
	}
	if got := Load(); got.Database != (Database{}) {
		t.Fatalf("文件不存在时 Load 应返回零值，得到 %+v", got.Database)
	}

	broken := filepath.Join(dir, "broken.json")
	// 就是安装脚本写坏的那一类：口令里的引号没转义。
	if err := os.WriteFile(broken, []byte("{\"database\":{\"password\":\"p\"a\"}}"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", broken)
	_, err := LoadChecked()
	if err == nil {
		t.Fatal("坏掉的 config.json 必须报错")
	}
	if !strings.Contains(err.Error(), "解析失败") {
		t.Fatalf("错误应说明是解析失败：%v", err)
	}
	// PostgresDSN 要把真正的原因带出来，而不是「未找到数据库配置」。
	if _, _, derr := PostgresDSN(); derr == nil || !strings.Contains(derr.Error(), "解析失败") {
		t.Fatalf("PostgresDSN 应带出解析错误，得到 %v", derr)
	}
}
