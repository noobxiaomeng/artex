package agent

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// 本文件的用例钉住「执行者沙箱」的开关与 argv 构造（哪个平台都能跑）；真的把命令关进 bubblewrap 跑一遍的
// 用例在 internal/execsandboxtest（Linux）。

func touchFile(t *testing.T, path string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// swapShellWrapHook 把「往 SDK 装钩子」这一步换成记录器：用例不真的往 SDK 的全局变量里写东西。
func swapShellWrapHook(t *testing.T, record func(actool.ShellWrapHook)) {
	t.Helper()
	orig := setShellWrapHook
	setShellWrapHook = record
	t.Cleanup(func() {
		setShellWrapHook = orig
		execSandboxActive = execSandbox{}
	})
}

func TestExecSandboxStaysOffWithoutConfig(t *testing.T) {
	sb := execSandboxFromEnv(func(string) string { return "" })
	if sb.enabled() {
		t.Fatalf("没设 ARTEX_EXEC_BWRAP 时不该启用：%+v", sb)
	}
	if got := sb.prefix(t.TempDir()); got != nil {
		t.Fatalf("没启用时不该有前缀：%q", got)
	}
	name, flags := sb.shellHook(t.TempDir(), "bash", []string{"-c"})
	if name != "bash" || !reflect.DeepEqual(flags, []string{"-c"}) {
		t.Fatalf("没启用时钩子应原样放行：%q %q", name, flags)
	}
	if got := sb.wrapArgv(t.TempDir(), []string{"python3", "x.py"}); !reflect.DeepEqual(got, []string{"python3", "x.py"}) {
		t.Fatalf("没启用时 argv 应原样放行：%q", got)
	}
}

func TestExecSandboxPrefix(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	maskDir := t.TempDir()
	blankA := touchFile(t, filepath.Join(t.TempDir(), "jwt.key"))
	blankB := touchFile(t, filepath.Join(t.TempDir(), "config.json"))
	// 挂回沙箱的 stub 目录「存在才挂」，跑 systemd-resolved 的机器上有、别的没有：指到不存在的路径，期望值在哪个平台都一样
	origStub := resolvedStubDir
	resolvedStubDir = filepath.Join(t.TempDir(), "no-resolved")
	t.Cleanup(func() { resolvedStubDir = origStub })
	sb := execSandboxFromEnv(func(key string) string {
		switch key {
		case "ARTEX_EXEC_BWRAP":
			return "/usr/bin/bwrap"
		case "ARTEX_EXEC_HOME":
			return home
		case "ARTEX_EXEC_MASK":
			return maskDir + ", " + filepath.Join(maskDir, "not-there")
		case "ARTEX_EXEC_BLANK":
			return blankA + "," + filepath.Join(work, "not-there.key") + "," + blankB
		}
		return ""
	})
	if !sb.enabled() {
		t.Fatal("设了 ARTEX_EXEC_BWRAP 就该启用")
	}
	homeSlash, workSlash := filepath.ToSlash(home), filepath.ToSlash(work)
	maskSlash, blankASlash, blankBSlash := filepath.ToSlash(maskDir), filepath.ToSlash(blankA), filepath.ToSlash(blankB)
	// 前缀只是 bwrap 的参数，不含程序名（钩子把程序名与参数分开交给 SDK）。挂载按目标路径由浅到深排：
	// 后挂的父目录会把先前挂在它下面的东西盖回去（/tmp 的绑定、任务目录上级的遮盖都撞过）。
	want := []string{
		"--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--die-with-parent",
		"--ro-bind", "/", "/",
		"--dev", "/dev",
		"--proc", "/proc",
		"--bind", "/tmp", "/tmp",
		"--bind", homeSlash, homeSlash,
		"--bind", workSlash, workSlash,
		"--tmpfs", maskSlash,
		"--ro-bind", "/dev/null", blankASlash,
		"--ro-bind", "/dev/null", blankBSlash,
		"--setenv", "HOME", homeSlash,
		"--",
	}
	if got := sb.prefix(work); !reflect.DeepEqual(got, want) {
		t.Fatalf("前缀不对（不存在的挂载点要略过，根是只读的，建不出来）：\n得到 %q\n期望 %q", got, want)
	}

	// 钩子：程序换成 bwrap，原来的 shell 与参数接在前缀后面；参数里不能再出现程序名。
	name, flags := sb.shellHook(work, "bash", []string{"-c"})
	if name != "/usr/bin/bwrap" {
		t.Fatalf("钩子应改用 bwrap，实际 %q", name)
	}
	if wantHook := append(append([]string{}, want...), "bash", "-c"); !reflect.DeepEqual(flags, wantHook) {
		t.Fatalf("钩子给的参数不对（多了程序名的话 bwrap 会把它当成要执行的命令）：\n得到 %q\n期望 %q", flags, wantHook)
	}
	// 调用方改了钩子给的切片，不能影响下一次（每次都是新切片）。
	flags[len(flags)-1] = "tampered"
	if _, again := sb.shellHook(work, "bash", []string{"-c"}); again[len(again)-1] != "-c" {
		t.Fatalf("钩子返回了共用切片：%q", again)
	}
	// 一整条 argv（script 类工具的 Python）：bwrap 接前缀，再接原 argv。
	wantArgv := append(append([]string{"/usr/bin/bwrap"}, want...), "python3", "x.py")
	if got := sb.wrapArgv(work, []string{"python3", "x.py"}); !reflect.DeepEqual(got, wantArgv) {
		t.Fatalf("wrapArgv 不对：%q", got)
	}
}

func TestExecSandboxWorkDirBindOnlyWhenUsable(t *testing.T) {
	sb := execSandboxFromEnv(func(key string) string {
		switch key {
		case "ARTEX_EXEC_BWRAP":
			return "/usr/bin/bwrap"
		case "ARTEX_EXEC_HOME":
			return t.TempDir()
		}
		return ""
	})
	work := t.TempDir()
	workSlash := filepath.ToSlash(work)
	withWork := sb.prefix(work)
	without := sb.prefix(filepath.Join(work, "missing"))
	workBind := []string{"--bind", workSlash, workSlash}
	if len(withWork)-len(without) != len(workBind) || !containsSubsequence(withWork, workBind) {
		t.Fatalf("工作目录存在时才多出 %q：有 %q，没有 %q", workBind, withWork, without)
	}
	if containsSubsequence(without, []string{"--bind", workSlash, workSlash}) {
		t.Fatalf("工作目录不存在时不该绑：%q", without)
	}
	// 相对路径的工作目录不绑（沙箱里对不上）。
	if got := sb.prefix("relative/dir"); len(got) != len(without) {
		t.Fatalf("相对路径的工作目录不该绑：%q", got)
	}
}

func TestInstallExecSandboxCreatesHomeAndHooks(t *testing.T) {
	home := filepath.Join(t.TempDir(), "worker-home")
	secret := touchFile(t, filepath.Join(t.TempDir(), "secret.conf"))
	missing := filepath.Join(t.TempDir(), "absent.conf")
	bwrap := touchFile(t, filepath.Join(t.TempDir(), "bwrap"))
	var installed actool.ShellWrapHook
	swapShellWrapHook(t, func(fn actool.ShellWrapHook) { installed = fn })

	getenv := func(key string) string {
		switch key {
		case "ARTEX_EXEC_BWRAP":
			return bwrap
		case "ARTEX_EXEC_HOME":
			return home
		}
		return ""
	}
	if err := InstallExecSandbox(getenv, secret, missing); err != nil {
		t.Fatalf("安装：%v", err)
	}
	info, err := os.Stat(home)
	if err != nil || !info.IsDir() {
		t.Fatalf("执行者的家目录应被建出来：%v", err)
	}
	if !execSandboxActive.enabled() {
		t.Fatal("装上之后应是启用状态")
	}
	if len(execSandboxActive.mask) == 0 || execSandboxActive.mask[0] != "/run" {
		t.Fatalf("/run 默认要盖住（PostgreSQL 的 unix socket、docker.sock 都在那下面）：%q", execSandboxActive.mask)
	}
	got := execSandboxActive.prefix(t.TempDir())
	if !containsSubsequence(got, []string{"--ro-bind", "/dev/null", filepath.ToSlash(secret)}) {
		t.Fatalf("调用方点名要盖住的文件应出现在前缀里：%q", got)
	}
	for _, arg := range got {
		if strings.Contains(arg, "absent.conf") {
			t.Fatalf("不存在的文件没什么可盖的，不该出现：%q", got)
		}
	}
	if installed == nil {
		t.Fatal("应把钩子装进 SDK")
	}
	name, flags := installed(t.TempDir(), "bash", []string{"-c"})
	if name != bwrap || !reflect.DeepEqual(flags[len(flags)-2:], []string{"bash", "-c"}) {
		t.Fatalf("装进 SDK 的钩子应改用 bwrap 并接上原来的 shell：%q %q", name, flags)
	}
	if containsSubsequence(flags, []string{bwrap}) {
		t.Fatalf("钩子给的参数里不该再出现程序名：%q", flags)
	}
}

func TestInstallExecSandboxRejectsMissingBwrap(t *testing.T) {
	var installed actool.ShellWrapHook
	swapShellWrapHook(t, func(fn actool.ShellWrapHook) { installed = fn })
	err := InstallExecSandbox(func(key string) string {
		switch key {
		case "ARTEX_EXEC_BWRAP":
			return filepath.Join(t.TempDir(), "no-such-bwrap")
		case "ARTEX_EXEC_HOME":
			return filepath.Join(t.TempDir(), "worker-home")
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "no-such-bwrap") {
		t.Fatalf("bwrap 不在就该报错，不该带着一个空开关跑起来：%v", err)
	}
	if execSandboxActive.enabled() || installed != nil {
		t.Fatal("报错时不该留下启用状态，也不该装钩子")
	}
}

func containsSubsequence(seq, sub []string) bool {
	for i := 0; i+len(sub) <= len(seq); i++ {
		if reflect.DeepEqual(seq[i:i+len(sub)], sub) {
			return true
		}
	}
	return false
}

func TestExecSandboxOffLeavesEverythingAlone(t *testing.T) {
	var installed actool.ShellWrapHook
	swapShellWrapHook(t, func(fn actool.ShellWrapHook) { installed = fn })
	if err := InstallExecSandbox(func(string) string { return "" }); err != nil {
		t.Fatal(err)
	}
	if execSandboxActive.enabled() {
		t.Fatal("没配置时不该启用")
	}
	if got := execSandboxActive.prefix(t.TempDir()); got != nil {
		t.Fatalf("没配置时不该有前缀：%q", got)
	}
	if installed != nil {
		t.Fatal("没配置时不该往 SDK 装钩子")
	}
}

// 挂载按目标路径由浅到深：盖住任务目录的上级时，上级的遮盖在前、任务目录的绑定在后（任务目录自己露出来）；
// 点名顶替的文件在任务目录里时，顶替排在任务目录的绑定之后。
func TestExecSandboxMountsGoShallowBeforeDeep(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "data")
	work := filepath.Join(data, "tasks", "T1")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := touchFile(t, filepath.Join(work, ".env"))
	home := filepath.Join(base, "worker-home")
	sb := execSandboxFromEnv(func(key string) string {
		switch key {
		case "ARTEX_EXEC_BWRAP":
			return "/usr/bin/bwrap"
		case "ARTEX_EXEC_HOME":
			return home
		case "ARTEX_EXEC_MASK":
			return data
		case "ARTEX_EXEC_BLANK":
			return secret
		}
		return ""
	})
	got := sb.prefix(work)
	position := func(seq ...string) int {
		for i := 0; i+len(seq) <= len(got); i++ {
			if reflect.DeepEqual(got[i:i+len(seq)], seq) {
				return i
			}
		}
		return -1
	}
	dataSlash, workSlash, secretSlash := filepath.ToSlash(data), filepath.ToSlash(work), filepath.ToSlash(secret)
	iMask := position("--tmpfs", dataSlash)
	iWork := position("--bind", workSlash, workSlash)
	iBlank := position("--ro-bind", "/dev/null", secretSlash)
	if iMask < 0 || iWork < 0 || iBlank < 0 || !(iMask < iWork && iWork < iBlank) {
		t.Fatalf("挂载要按路径由浅到深排：遮盖 %d、任务目录 %d、顶替 %d\n%q", iMask, iWork, iBlank, got)
	}
}

// 盖住 /run 以后，systemd-resolved 的 stub 跟着被盖掉（/etc/resolv.conf 指过去的 stub-resolv.conf 就在 /run/systemd/resolve
// 下面），沙箱里解析不了域名（VPS 上实测：getent 空、curl 000）。这一个目录要原样只读挂回来，且排在 /run 的遮盖之后。
func TestExecSandboxPrefixBindsBackResolvedStub(t *testing.T) {
	stub := t.TempDir()
	orig := resolvedStubDir
	t.Cleanup(func() { resolvedStubDir = orig })
	home, work := t.TempDir(), t.TempDir()
	sb := execSandboxFromEnv(func(key string) string {
		switch key {
		case "ARTEX_EXEC_BWRAP":
			return "/usr/bin/bwrap"
		case "ARTEX_EXEC_HOME":
			return home
		}
		return ""
	})
	sb.mask = []string{"/run"} // InstallExecSandbox 默认盖住 /run
	position := func(got []string, seq ...string) int {
		for i := 0; i+len(seq) <= len(got); i++ {
			if reflect.DeepEqual(got[i:i+len(seq)], seq) {
				return i
			}
		}
		return -1
	}
	stubMount := []string{"--ro-bind", filepath.ToSlash(stub), filepath.ToSlash(stub)}

	resolvedStubDir = stub
	got := sb.prefix(work)
	iStub := position(got, stubMount...)
	if iStub < 0 {
		t.Fatalf("stub 目录存在时要把它只读挂回沙箱：\n%q", got)
	}
	if iRun := position(got, "--tmpfs", sandboxPath("/run")); iRun >= 0 && iRun > iStub {
		t.Fatalf("stub 的挂载要排在 /run 的遮盖之后（否则被盖回去）：/run %d、stub %d\n%q", iRun, iStub, got)
	}

	resolvedStubDir = filepath.Join(t.TempDir(), "not-there")
	if got := sb.prefix(work); position(got, stubMount...) >= 0 {
		t.Fatalf("stub 目录不存在（没跑 systemd-resolved 的机器）时不该挂：%q", got)
	}
}
