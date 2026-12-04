//go:build linux

package execsandboxtest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

// 两个只在这组用例里出现的 sleep 时长，用来在宿主上认沙箱里起来的进程。
const (
	orphanSleep = "sleep 31337"
	killedSleep = "sleep 31338"
	// 宿主上不该被写出来的探针。
	probeFile = "/usr/artex-sandbox-probe"
)

type rig struct {
	home string // 执行者在沙箱里的家目录
	work string // 任务的工作目录
	mgr  *actool.Manager
}

// newRig 按线上同一套变量名装好沙箱（家目录与任务目录都在临时目录下，不碰系统目录），再开一个 SDK 的任务管理器。
// 调用方要先设的 ARTEX_EXEC_MASK 由 t.Setenv 负责，这里不替它清。
func newRig(t *testing.T, blank ...string) *rig {
	t.Helper()
	bwrap := strings.TrimSpace(os.Getenv("ARTEX_TEST_BWRAP"))
	if bwrap == "" {
		t.Skip("设 ARTEX_TEST_BWRAP=<bwrap 路径> 才跑")
	}
	base := t.TempDir()
	r := &rig{
		home: filepath.Join(base, "worker-home"),
		work: filepath.Join(base, "data", "tasks", "T1"),
	}
	for _, d := range []string{r.home, r.work} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("ARTEX_EXEC_BWRAP", bwrap)
	t.Setenv("ARTEX_EXEC_HOME", r.home)
	if err := agent.InstallExecSandbox(os.Getenv, blank...); err != nil {
		t.Fatalf("装沙箱：%v", err)
	}
	mgr, err := actool.NewManager("execsandbox-" + strconv.Itoa(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Cleanup)
	r.mgr = mgr
	return r
}

func (r *rig) toolContext() *actool.ToolContext {
	return &actool.ToolContext{
		WorkingDir: r.work,
		Tasks:      r.mgr,
		BaseEnv:    agent.ShellChildEnv(nil, nil),
	}
}

// bash 经 SDK 的 Bash 工具跑一条命令——线上执行者走的同一条路（任务管理器 → Spawn → 钩子）。返回工具输出，
// 命令失败时输出里有 [exit code N]。
func (r *rig) bash(t *testing.T, command string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	input, _ := json.Marshal(map[string]any{"command": command, "timeout_ms": 80000})
	res, err := actool.NewBash().Call(ctx, input, r.toolContext())
	if err != nil {
		t.Fatalf("Bash %q：%v", command, err)
	}
	return res.Flatten()
}

func mustContain(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Fatalf("输出里缺 %q：\n%s", w, out)
		}
	}
}

// processGone 在限期内等宿主上再也找不到命令行含 pattern 的进程。
func processGone(pattern string) bool {
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := exec.Command("pgrep", "-f", pattern).Run()
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
			return true
		}
		if err != nil {
			return false // pgrep 自己出错，当没走干净
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// processAppears 等宿主上出现命令行含 pattern 的进程。
func processAppears(t *testing.T, pattern string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if exec.Command("pgrep", "-f", pattern).Run() == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("宿主上没等到 %q 起来", pattern)
}

// TestSandboxWorkDirAndIdentity：命令在任务目录里跑、写得进文件；家目录是给执行者建的那一个；身份还是同一个
// 系统用户（平台进程读得到它写的文件）；沙箱里的 1 号进程是 bwrap。
func TestSandboxWorkDirAndIdentity(t *testing.T) {
	r := newRig(t)
	out := r.bash(t, `pwd; echo hi > out.txt; cat out.txt; echo "home=$HOME"; echo "uid=$(id -u)"; echo "pid1=$(cat /proc/1/comm)"`)
	mustContain(t, out,
		r.work+"\n",
		"hi",
		"home="+r.home,
		"uid="+strconv.Itoa(os.Getuid()),
		"pid1=bwrap")
	if b, err := os.ReadFile(filepath.Join(r.work, "out.txt")); err != nil || strings.TrimSpace(string(b)) != "hi" {
		t.Fatalf("平台进程应读得到执行者写的文件：%v %q", err, b)
	}
}

// TestSandboxRootIsReadOnly：根文件系统只读——直接写不行，经任务目录里的符号链接绕出去也不行；宿主上不留探针。
func TestSandboxRootIsReadOnly(t *testing.T) {
	r := newRig(t)
	out := r.bash(t, `touch `+probeFile+` 2>&1; echo "rc=$?"; echo x > /etc/artex-sandbox-probe 2>&1; echo "rc2=$?"; `+
		`ln -sfn /etc/artex-sandbox-probe escape; echo x > escape 2>&1; echo "rc3=$?"`)
	mustContain(t, out, "Read-only file system", "rc=1", "rc2=1", "rc3=1")
	for _, p := range []string{probeFile, "/etc/artex-sandbox-probe"} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("宿主上出现了探针 %s", p)
		}
	}
}

// TestSandboxBlanksSecretsAndMasksDirs：点名的文件读不到、点名的目录是空的，宿主上内容还在；/run 盖成空的。
func TestSandboxBlanksSecretsAndMasksDirs(t *testing.T) {
	base := t.TempDir()
	secret := filepath.Join(base, "config.json")
	masked := filepath.Join(base, "secrets")
	if err := os.WriteFile(secret, []byte(`{"password":"TOP-SECRET-VALUE"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(masked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(masked, "key"), []byte("MASKED-VALUE"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_EXEC_MASK", masked)
	r := newRig(t, secret)
	out := r.bash(t, fmt.Sprintf(`echo "secret_bytes=$(wc -c < %s)"; echo "secret=$(cat %s)"; echo "masked_entries=$(ls -A %s | wc -l)"; `, secret, secret, masked)+
		fmt.Sprintf(`cat %s 2>&1; echo "rc=$?"`, filepath.Join(masked, "key")))
	// 顶替后的文件读不到——bwrap 对这种绑定不带设备位，/dev/null 打不开，报 Permission denied（WSL2 实测）；
	// 有的环境会是空文件。两种都算盖住，关键是内容读不到。
	if !strings.Contains(out, "secret_bytes=0") && !strings.Contains(out, "Permission denied") {
		t.Fatalf("被顶替的配置文件应读不到或读出来是空的：\n%s", out)
	}
	mustContain(t, out, "masked_entries=0", "No such file")
	if strings.Contains(out, "TOP-SECRET-VALUE") || strings.Contains(out, "MASKED-VALUE") {
		t.Fatalf("沙箱里读到了被盖住的内容：\n%s", out)
	}
	if b, err := os.ReadFile(secret); err != nil || !strings.Contains(string(b), "TOP-SECRET-VALUE") {
		t.Fatalf("宿主上的内容应原样：%v %q", err, b)
	}
	if _, err := os.Stat("/run"); err == nil {
		mustContain(t, r.bash(t, `echo "run_entries=$(ls -A /run | wc -l)"`), "run_entries=0")
	}
}

// TestSandboxMaskedParentKeepsWorkDir：把任务目录的上级（数据目录）整个盖住时，任务目录自己仍露出来、写得进，
// 同级的别的目录看不见。挂载顺序必须先绑定后遮盖，否则后挂的父目录会把遮盖盖回去。
func TestSandboxMaskedParentKeepsWorkDir(t *testing.T) {
	r := newRig(t)
	data := filepath.Dir(filepath.Dir(r.work)) // <base>/data，任务目录的上级
	archives := filepath.Join(data, "archives")
	if err := os.MkdirAll(archives, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archives, "old.zip"), []byte("OTHER-TASK-DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_EXEC_MASK", data)
	if err := agent.InstallExecSandbox(os.Getenv); err != nil {
		t.Fatal(err)
	}
	out := r.bash(t, `echo hi > out.txt; echo "data_entries=$(ls -A `+data+` | tr '\n' ' ')"; ls `+archives+` 2>&1; echo "done"`)
	mustContain(t, out, "data_entries=tasks ", "No such file", "done")
	if strings.Contains(out, "OTHER-TASK-DATA") {
		t.Fatalf("被盖住的目录不该露出来：\n%s", out)
	}
	if b, err := os.ReadFile(filepath.Join(r.work, "out.txt")); err != nil || strings.TrimSpace(string(b)) != "hi" {
		t.Fatalf("任务目录自己应写得进：%v %q", err, b)
	}
}

// TestSandboxCannotSeeOrSignalPlatform：沙箱里看不到宿主的进程，拿平台的进程号发信号也不存在。
func TestSandboxCannotSeeOrSignalPlatform(t *testing.T) {
	r := newRig(t)
	out := r.bash(t, `echo "procs=$(ps -e --no-headers | wc -l)"`)
	m := regexp.MustCompile(`procs=(\d+)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("没数到沙箱里的进程：\n%s", out)
	}
	if n, _ := strconv.Atoi(m[1]); n > 12 {
		t.Fatalf("沙箱里只该有自己这几个进程，数到 %d：\n%s", n, out)
	}
	out = r.bash(t, fmt.Sprintf(`kill -0 %d 2>&1; echo "rc=$?"; kill -KILL %d 2>&1; echo "rc2=$?"`, os.Getpid(), os.Getpid()))
	mustContain(t, out, "No such process", "rc=1", "rc2=1")
}

// TestSandboxSharesTmpAndNetwork：/tmp 与平台共享（SDK 的任务输出、描述文件都写在那下面），回环网络照常能连。
func TestSandboxSharesTmpAndNetwork(t *testing.T) {
	r := newRig(t)
	dir, err := os.MkdirTemp("", "artex-sb-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	marker, back := filepath.Join(dir, "marker"), filepath.Join(dir, "back")
	if err := os.WriteFile(marker, []byte("from-host\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustContain(t, r.bash(t, fmt.Sprintf(`cat %s; echo from-sandbox > %s`, marker, back)), "from-host")
	if b, err := os.ReadFile(back); err != nil || strings.TrimSpace(string(b)) != "from-sandbox" {
		t.Fatalf("平台应读得到执行者写进 /tmp 的文件：%v %q", err, b)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- ""
			return
		}
		b, _ := io.ReadAll(c)
		c.Close()
		got <- string(b)
	}()
	mustContain(t, r.bash(t, fmt.Sprintf(`exec 3<>/dev/tcp/127.0.0.1/%d && echo net-ok >&3; echo "rc=$?"`, ln.Addr().(*net.TCPAddr).Port)), "rc=0")
	select {
	case b := <-got:
		mustContain(t, b, "net-ok")
	case <-time.After(5 * time.Second):
		t.Fatal("沙箱里的回环连接没到平台")
	}
}

// TestSandboxTearsDownOrphansAndKills：一条命令结束后沙箱跟着拆，命令里甩到后台的进程活不过这一条；
// 平台 Kill 一个在跑的任务，沙箱里的进程跟着死（超时与停止不会失效）。
func TestSandboxTearsDownOrphansAndKills(t *testing.T) {
	r := newRig(t)
	r.bash(t, orphanSleep+` & echo started`)
	if !processGone(orphanSleep) {
		t.Fatalf("命令结束了，%s 还在宿主上", orphanSleep)
	}
	task, err := r.mgr.Spawn(actool.SpawnSpec{
		Command:    killedSleep,
		Kind:       actool.KindBash,
		WorkingDir: r.work,
		BaseEnv:    agent.ShellChildEnv(nil, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	processAppears(t, killedSleep)
	r.mgr.Kill(task.ID)
	if !processGone(killedSleep) {
		t.Fatalf("Kill 之后 %s 还在宿主上", killedSleep)
	}
}

// TestSandboxExitCodePropagates：退出码照常带回去。
func TestSandboxExitCodePropagates(t *testing.T) {
	r := newRig(t)
	mustContain(t, r.bash(t, `echo before; exit 7`), "before", "[exit code 7]")
}

// TestSandboxPtySession：交互会话（shell_open / shell_send）也在沙箱里。
func TestSandboxPtySession(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	tc := r.toolContext()
	res, err := actool.NewShellOpen().Call(ctx, json.RawMessage(`{"command":"bash","mode":"hands-free"}`), tc)
	if err != nil || res.IsError {
		t.Fatalf("shell_open：%v %s", err, res.Flatten())
	}
	var opened struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &opened); err != nil || opened.SessionID == "" {
		t.Fatalf("没拿到会话 id：%v %s", err, res.Flatten())
	}
	defer func() {
		_, _ = actool.NewShellClose().Call(ctx, json.RawMessage(fmt.Sprintf(`{"session_id":%q}`, opened.SessionID)), tc)
	}()
	send := func(text string) string {
		t.Helper()
		input := fmt.Sprintf(`{"session_id":%q,"text":%q,"submit":true,"quiet_ms":400,"timeout_ms":20000}`, opened.SessionID, text)
		res, err := actool.NewShellSend().Call(ctx, json.RawMessage(input), tc)
		if err != nil || res.IsError {
			t.Fatalf("shell_send：%v %s", err, res.Flatten())
		}
		var sent struct {
			Output string `json:"output"`
		}
		if err := json.Unmarshal([]byte(res.Flatten()), &sent); err != nil {
			t.Fatalf("解析 shell_send 的返回：%v %s", err, res.Flatten())
		}
		return sent.Output
	}
	mustContain(t, send(`echo PTY-$((6*7)); echo "home=$HOME"; touch /usr/artex-sandbox-probe 2>&1; echo "rc=$?"`),
		"PTY-42", "home="+r.home, "rc=1")
	if _, err := os.Stat(probeFile); err == nil {
		t.Fatalf("宿主上出现了探针 %s", probeFile)
	}
}

// TestWrapExecArgvForDirectSpawns：不经 SDK 钩子的派生点（script 类工具的 Python）拿 WrapExecArgv 拼出来的 argv
// 启动，一样在沙箱里。
func TestWrapExecArgvForDirectSpawns(t *testing.T) {
	r := newRig(t)
	script := filepath.Join(r.work, "probe.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nid -u > uid.txt\ntouch "+probeFile+" 2>&1; echo \"rc=$?\"\necho \"pid1=$(cat /proc/1/comm)\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	argv := agent.WrapExecArgv(r.work, []string{"/bin/sh", script})
	if argv[0] == "/bin/sh" {
		t.Fatalf("没经沙箱：%q", argv)
	}
	c := exec.Command(argv[0], argv[1:]...)
	c.Dir = r.work
	c.Env = agent.ShellChildEnv(nil, nil)
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("包装后的 argv 起不来：%v\n%s", err, out)
	}
	mustContain(t, string(out), "rc=1", "pid1=bwrap")
	if b, err := os.ReadFile(filepath.Join(r.work, "uid.txt")); err != nil || strings.TrimSpace(string(b)) != strconv.Itoa(os.Getuid()) {
		t.Fatalf("沙箱里的 uid 应与平台进程相同：%v %q", err, b)
	}
	if _, err := os.Stat(probeFile); err == nil {
		t.Fatalf("宿主上出现了探针 %s", probeFile)
	}
}
