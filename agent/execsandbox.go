package agent

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// 执行者沙箱（Linux，bubblewrap）。
//
// 规则层（intercept）拦的是「看得出来要干什么」的命令；这里是第二道：模型发起的子进程在 bubblewrap 里跑，
// 根文件系统只读，可写的只有自己的任务目录、/tmp 和执行者的家目录；平台的配置文件、jwt.key 用 /dev/null 顶替
// （顶替后读不到）；/run 盖成空的 tmpfs（藏住 PostgreSQL 的 unix socket——Ubuntu 的 pg_hba 对本机连接默认是 peer，
// 同一个系统用户免密——与 docker.sock）；PID / IPC / UTS 各自独立，沙箱里看不到平台进程，也没法给它发信号。
//
// 为什么是沙箱而不是换个低权限账号：换了账号之后，非 root 的平台进程杀不掉模型的子进程（超时与停止都会失效）；
// 沙箱里还是同一个 uid，bwrap 一死整个沙箱跟着死（--die-with-parent 加 PID 命名空间）。
//
// 默认不开。平台进程的环境里设 ARTEX_EXEC_BWRAP=<bwrap 路径> 才启用（Windows 上没有 bwrap，本机不适用——本机靠
// 规则层与数据库的密码认证）。配套的变量：
//   - ARTEX_EXEC_HOME：执行者在沙箱里的家目录（默认 /var/lib/artex-worker），启用时建出来（0700），沙箱里可写；
//   - ARTEX_EXEC_MASK：逗号分隔的目录，沙箱里用空 tmpfs 盖住；
//   - ARTEX_EXEC_BLANK：逗号分隔的文件，沙箱里用 /dev/null 顶替。
//
// 挂载点必须已经存在（根是只读的，bwrap 建不出来），不存在的条目略过。临时目录写死 /tmp，与平台共享（别给服务设
// TMPDIR）；数据目录只读可见。一条命令结束后沙箱跟着拆，命令里用 & 甩到后台的进程活不过这一条——要常驻用
// Bash 的 run_in_background（那是一次独立的沙箱）。
//
// 覆盖的派生点：SDK 的 Bash（托管 / 同步）、PTY 会话（shell_open）经 ShellWrapHook；script 类自定义工具的 Python
// 经 WrapExecArgv（server/customtool.go）。MCP 子进程不受影响（另起环境、不经 shell）。网络照常。

const (
	execBwrapVar    = "ARTEX_EXEC_BWRAP"
	execHomeVar     = "ARTEX_EXEC_HOME"
	execMaskVar     = "ARTEX_EXEC_MASK"
	execBlankVar    = "ARTEX_EXEC_BLANK"
	defaultExecHome = "/var/lib/artex-worker"
)

type execSandbox struct {
	bwrap string   // bubblewrap 的路径；空 = 不启用
	home  string   // 执行者在沙箱里的家目录
	mask  []string // 沙箱里用空 tmpfs 盖住的目录
	blank []string // 沙箱里用 /dev/null 顶替的文件
}

var (
	execSandboxActive execSandbox
	// setShellWrapHook 是「往 SDK 装钩子」这一步，用例换成记录器。
	setShellWrapHook = actool.SetShellWrapHook
	// resolvedStubDir 是 systemd-resolved 的运行目录：/etc/resolv.conf 通常是指到它下面 stub-resolv.conf 的符号链接。
	// /run 被盖住以后沙箱里解析不了域名，所以这一个目录要挂回来（存在才挂）。用例会把它指到临时目录。
	resolvedStubDir = "/run/systemd/resolve"
)

func execSandboxFromEnv(getenv func(string) string) execSandbox {
	sb := execSandbox{
		bwrap: strings.TrimSpace(getenv(execBwrapVar)),
		home:  strings.TrimSpace(getenv(execHomeVar)),
		mask:  splitPathList(getenv(execMaskVar)),
		blank: splitPathList(getenv(execBlankVar)),
	}
	if sb.home == "" {
		sb.home = defaultExecHome
	}
	return sb
}

// splitPathList 拆逗号分隔的路径表，空白项丢掉。
func splitPathList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (s execSandbox) enabled() bool { return s.bwrap != "" }

// InstallExecSandbox 按平台进程的环境决定开不开沙箱；开的话建好执行者的家目录、把钩子装进 SDK。blank 是调用方
// 点名要顶替掉的文件（平台的配置文件、jwt.key 那几处）。bwrap 不在就报错——带着一个空开关跑起来，模型的每条
// 命令都会失败，不如启动时就停。
func InstallExecSandbox(getenv func(string) string, blank ...string) error {
	sb := execSandboxFromEnv(getenv)
	if !sb.enabled() {
		return nil
	}
	if !pathExistsAs(sb.bwrap, false) {
		return fmt.Errorf("执行者沙箱: 找不到 bubblewrap（%s）", sb.bwrap)
	}
	if err := os.MkdirAll(sb.home, 0o700); err != nil {
		return fmt.Errorf("执行者沙箱: 建家目录 %s: %w", sb.home, err)
	}
	sb.blank = append(sb.blank, blank...)
	// /run 默认盖住：PostgreSQL 的 unix socket（Ubuntu 的 pg_hba 对本机连接默认是 peer，同一个系统用户免密）与
	// docker.sock 都在那下面。排最前面，运维点名的目录跟在后面。
	sb.mask = append([]string{"/run"}, sb.mask...)
	execSandboxActive = sb
	setShellWrapHook(sb.shellHook)
	log.Printf("[exec-sandbox] 已启用: bwrap=%s home=%s", sb.bwrap, sb.home)
	return nil
}

// WrapExecArgv 给不经 SDK 钩子的派生点用（script 类工具的 Python）：启用时在 argv 前面接上 bwrap，没启用原样返回。
func WrapExecArgv(workDir string, argv []string) []string {
	return execSandboxActive.wrapArgv(workDir, argv)
}

// prefix 拼出 bwrap 的参数（不含程序名，含结尾的 --）；没启用返回 nil。程序名单独给：SDK 的钩子把它与参数
// 分开交给 exec.Command，参数里再带一遍的话 bwrap 会把它当成要执行的命令。
//
// 挂载按目标路径由浅到深排：后挂的父目录会把先前挂在它下面的东西盖回去。两种方向都撞过——先遮盖 /tmp 下面
// 的目录、后绑定 /tmp，遮盖被盖回去；先绑定任务目录、后遮盖它的上级，任务目录被盖回去。
func (s execSandbox) prefix(workDir string) []string {
	if !s.enabled() {
		return nil
	}
	home := sandboxPath(s.home)
	mounts := []execMount{
		{"/", []string{"--ro-bind", "/", "/"}},
		{"/dev", []string{"--dev", "/dev"}},
		{"/proc", []string{"--proc", "/proc"}},
		{"/tmp", []string{"--bind", "/tmp", "/tmp"}},
		{home, []string{"--bind", home, home}},
	}
	// /run 默认被盖住，systemd-resolved 的运行目录跟着被盖掉的话沙箱里解析不了域名：只把这一个目录只读挂回来
	// （里面是 resolv.conf 与 127.0.0.53 的说明文件，没有 socket）。按路径深度排在 /run 的遮盖之后。
	if pathExistsAs(resolvedStubDir, true) {
		p := sandboxPath(resolvedStubDir)
		mounts = append(mounts, execMount{p, []string{"--ro-bind", p, p}})
	}
	if filepath.IsAbs(workDir) && pathExistsAs(workDir, true) {
		p := sandboxPath(workDir)
		mounts = append(mounts, execMount{p, []string{"--bind", p, p}})
	}
	for _, dir := range s.mask {
		if pathExistsAs(dir, true) {
			p := sandboxPath(dir)
			mounts = append(mounts, execMount{p, []string{"--tmpfs", p}})
		}
	}
	for _, file := range s.blank {
		if pathExistsAs(file, false) {
			p := sandboxPath(file)
			mounts = append(mounts, execMount{p, []string{"--ro-bind", "/dev/null", p}})
		}
	}
	sort.SliceStable(mounts, func(i, j int) bool { return pathDepth(mounts[i].path) < pathDepth(mounts[j].path) })
	args := []string{
		"--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--die-with-parent",
	}
	for _, m := range mounts {
		args = append(args, m.args...)
	}
	return append(args, "--setenv", "HOME", home, "--")
}

// execMount 是一条挂载：path 是它在沙箱里的目标路径（只用来排顺序），args 是给 bwrap 的参数。
type execMount struct {
	path string
	args []string
}

// pathDepth 数路径有几层（/ 是 0 层）。
func pathDepth(p string) int {
	return len(strings.FieldsFunc(strings.Trim(p, "/"), func(r rune) bool { return r == '/' }))
}

// shellHook 是装进 SDK 的 ShellWrapHook：程序换成 bwrap，原来的 shell 与参数接在前缀后面。
func (s execSandbox) shellHook(workDir, shell string, flags []string) (string, []string) {
	if !s.enabled() {
		return shell, flags
	}
	out := append(s.prefix(workDir), shell)
	return s.bwrap, append(out, flags...)
}

func (s execSandbox) wrapArgv(workDir string, argv []string) []string {
	if !s.enabled() || len(argv) == 0 {
		return argv
	}
	return append(append([]string{s.bwrap}, s.prefix(workDir)...), argv...)
}

// pathExistsAs 报告路径存在且类型相符（dir 为真要目录，否则要文件）。
func pathExistsAs(p string, dir bool) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir() == dir
}

// sandboxPath 给出挂载点在沙箱里的绝对路径（正斜杠）。
func sandboxPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	return filepath.ToSlash(p)
}
