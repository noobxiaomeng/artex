package agent

import (
	"os"
	"regexp"
	"strings"
)

// 执行者 shell 的「基底环境」。
//
// SDK 的 Bash 子进程（前台、后台、交互）默认原样继承平台进程的全量环境，再叠上 proxyEnv 的代理项。
// 平台进程继承的是 Windows 的持久环境（Machine + User 两档），里面会有密钥形状的东西——2026-12-02 实测
// 有 GITHUB_MCP_CLIENT_SECRET，worker 一条 env 就把它带进工具输出、发给模型。这里把起点换成白名单：
// 四个角色（主 agent / 执行者 / 对话 / 规划者）建会话时都带 BashBaseEnv（各自拼 agentcore.Options 的地方）。
//
// 留哪些：
//   - Windows 登录会话的标准变量，按名字（不分大小写）——程序启动、找系统目录、找用户目录靠它们；
//   - 定位工具链的 *_HOME / *PATH / *_ROOT（JAVA_HOME、PLAYWRIGHT_BROWSERS_PATH、GOROOT 一类）；
//   - 名字像密钥的（secretishEnvName）一律不留，后缀规则也救不了它；例外只有 ssh-agent 的 socket 路径与
//     进程号两个名字，运维在 ARTEX_SHELL_ENV_ALLOW 里点名才留（worker 借不借得到管理员的 ssh-agent 由运维定）；
//   - 别的都不留（ZCode 这类工具自己的目录变量、RUSTUP_DIST_SERVER 一类）。
//
// 要给某个工具多留一个变量：在平台进程的环境里设 ARTEX_SHELL_ENV_ALLOW（逗号分隔的名字）。密钥形状的
// 名字加进去也不生效（只有上面那两个例外）——工具要密钥应该走它自己的通道（MCP 服务端的环境、技能自己的配置），不该经 shell。
// MCP 子进程不走这里（SDK 的 mcp/stdio 另起环境），GitHub MCP 自己的密钥不受影响。

// shellEnvAllowVar 是运维给执行者 shell 追加环境变量的出口（逗号分隔的名字），设在平台进程的环境里。
const shellEnvAllowVar = "ARTEX_SHELL_ENV_ALLOW"

// secretishEnvName 命中「名字像密钥」的环境变量名，一律不进执行者的 shell。
var secretishEnvName = regexp.MustCompile(`(?i)KEY|TOKEN|SECRET|PASSW|CREDENTIAL|DSN|AUTH|COOKIE`)

// secretishExceptions 是密钥形状硬线仅有的例外（小写）：ssh-agent 的 socket 路径与进程号，名字撞上 AUTH / KEY
// 的子串，本身却不含密钥。也不是默认放行——运维在 ARTEX_SHELL_ENV_ALLOW 里点名才留（worker 借不借得到
// 管理员的 ssh-agent 由运维定）；别的密钥形状名字写进追加名单照样不留。
var secretishExceptions = map[string]bool{"ssh_auth_sock": true, "ssh_agent_pid": true}

// secretish 报告变量名像不像密钥。白名单判定与追加名单共用这一处判定，别在别处再写一遍正则。
func secretish(name string) bool { return secretishEnvName.MatchString(name) }

// shellEnvCore 是 Windows 登录会话的标准变量（小写），外加几个换平台也用得上的（HOME / GOROOT / TMPDIR / LANG / TERM / SHELL）。
var shellEnvCore = map[string]bool{
	"allusersprofile": true, "appdata": true,
	"commonprogramfiles": true, "commonprogramfiles(x86)": true, "commonprogramw6432": true,
	"computername": true, "comspec": true, "driverdata": true, "goroot": true,
	"homedrive": true, "homepath": true, "home": true,
	"localappdata": true, "logonserver": true, "number_of_processors": true, "nvm_symlink": true,
	"os": true, "path": true, "pathext": true, "psmodulepath": true,
	"processor_architecture": true, "processor_identifier": true, "processor_level": true, "processor_revision": true,
	"programdata": true, "programfiles": true, "programfiles(x86)": true, "programw6432": true, "public": true,
	"sessionname": true, "systemdrive": true, "systemroot": true, "windir": true,
	"temp": true, "tmp": true, "tmpdir": true,
	"userdomain": true, "userdomain_roamingprofile": true, "username": true, "userprofile": true,
	"lang": true, "lc_all": true, "term": true, "shell": true,
}

// shellEnvKept 报告环境变量名在不在白名单里（名字不分大小写）：密钥形状的一律不在，其余看标准变量表或
// 工具链目录后缀。运维的追加名单不在这里判（见 shellBaseEnvFrom）。
func shellEnvKept(name string) bool {
	if name == "" || secretish(name) {
		return false
	}
	lower := strings.ToLower(name)
	if shellEnvCore[lower] {
		return true
	}
	return strings.HasSuffix(lower, "_home") || strings.HasSuffix(lower, "path") || strings.HasSuffix(lower, "_root")
}

// shellBaseEnvFrom 从一份环境（os.Environ 的形状）里挑出子进程的基底环境：条目原文不动、顺序不变；
// extra 是 ARTEX_SHELL_ENV_ALLOW 的值（逗号分隔的名字）。没有名字的条目（Windows 的 =C:=…）丢掉。
// 密钥形状的名字是硬线——在白名单里、在追加名单里都不留；只有 secretishExceptions 里的名字被追加名单点到才留。
func shellBaseEnvFrom(environ []string, extra string) []string {
	allowed := map[string]bool{}
	for _, name := range strings.Split(extra, ",") {
		if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
			allowed[name] = true
		}
	}
	out := make([]string, 0, len(environ))
	for _, entry := range environ {
		name, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		lower := strings.ToLower(name)
		if secretish(name) && !(secretishExceptions[lower] && allowed[lower]) {
			continue
		}
		if !shellEnvKept(name) && !allowed[lower] {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// shellBaseEnv 是当前进程环境的白名单，建会话时交给 SDK 当 Bash 子进程的基底环境。
func shellBaseEnv() []string {
	return shellBaseEnvFrom(os.Environ(), os.Getenv(shellEnvAllowVar))
}

// ShellChildEnv 给「模型可触发、但不经 SDK 的 Bash 工具起的子进程」拼环境（script 类自定义工具等）：
// 以基底 base 出发（SDK 的 ToolContext.BaseEnv），没给基底就用当前进程的白名单——不回落到继承；
// extra 叠在后面，同名时后者生效（与 SDK 的 childEnv 同序，只是基底为空时不继承）。
func ShellChildEnv(base, extra []string) []string {
	if base == nil {
		base = shellBaseEnv()
	}
	out := make([]string, 0, len(base)+len(extra))
	out = append(out, base...)
	return append(out, extra...)
}
