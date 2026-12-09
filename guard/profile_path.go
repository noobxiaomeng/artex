package guard

import (
	"context"
	"encoding/json"
	"path"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
)

// 档位禁用项的文件路径闸门（任务 19）。装配期按档剔除技能与 MCP（agent/profile_filter.go）
// 只保证「不在可见列表里、不连接、不出现」，磁盘上的文件仍能被 agent 直接读、直接跑：
//
//	cat E:/ARTEX/skills/fofa-src/SKILL.md
//	python E:/ARTEX/skills/fofa-src/scripts/a.py
//	node E:/ARTEX/mcp/fofa/server.js
//
// 本文件补上文件路径层：候选路径归一后落在当前档位禁用的技能目录或 MCP 脚本之下 → 拒绝。
// 这是平台的固定行为，不进规则表、不走审批、也不因档位放宽。
//
// 判定字段（禁用清单）的真值来源是 ProfilePathSource，生产实现每次读 DB 当前快照
// （server/profile_path_source.go）。闸门自己不读库：没有来源的 Guard（chat 会话、
// 不属于任何任务的会话）行为与改前逐字节一致。

// ProfilePathRoot 是一条「被禁用的磁盘路径」：技能目录本身或某个 MCP 的本地脚本文件。
// Label 是被禁项的展示名（技能名或 MCP 名），Kind 是它的类别（「技能」/「MCP」），
// 两者只用于拒绝理由——理由必须写明被禁的是哪一项，否则模型无从判断该换哪条路。
type ProfilePathRoot struct {
	Path  string
	Label string
	Kind  string
}

// ProfilePaths 是一次调用要对照的东西。
type ProfilePaths struct {
	// Profile 是当前档位 key，只用于拒绝理由；空串表示来源没给出（理由里省略）。
	Profile string
	// Roots 是禁用的绝对路径：技能目录本身，或 MCP 脚本文件。候选路径落在它们之下就拒绝。
	Roots []ProfilePathRoot
	// Bases 是解析相对路径要用的基准目录。按顺序都试，任何一个解析后落在 Roots 之下
	// 就拒绝。为空时只判绝对路径。**必须按由深到浅排列**（本次 run 的 cwd、任务目录、
	// 各级上级）：Cwd 缺失时文件类工具的相对 path 只用第一个当近似，顺序错了会把
	// `path:"."` 解析成某个祖先目录。
	Bases []string
	// Cwd 是本次 run 的真实工作目录（worker 的 <数据>/tasks/<id>/i<n>、planner 的
	// <数据>/tasks/<id>）；取不到时为空。
	//
	// 它单独存在是因为 Bases 里混着兜底用的祖先目录（E:\ARTEX、E:\）：工具的 path 参数
	// **只按这一个** cwd 解析（.custom/norma/tool/search.go:204-211、ls.go:42-48），
	// 拿祖先目录去试会把「搜自己的当前目录」误判成「要搜禁用目录的祖先」。
	Cwd string
}

// ProfilePathSource 报告这次调用所处的任务、当前档位禁用了哪些磁盘路径。
type ProfilePathSource interface {
	// ctx 里既没有任务 ID 也没有 Runtime（没挂档位）：返回空的 ProfilePaths 和 nil，
	// 不读库、不读盘。
	// 挂了档位而当前快照的禁用表为空：读一次库确认之后返回空的 ProfilePaths 和 nil，
	// 不读盘。
	// 「挂过档位但拿不到快照」返回 error，调用方按拒绝处理（fail-closed）。
	DisabledPaths(ctx context.Context) (ProfilePaths, error)
}

// SetProfilePathSource 装上来源。nil 等于不装：构造函数的签名因此不用改。
func (g *Guard) SetProfilePathSource(src ProfilePathSource) {
	g.profilePathSrc = src
}

// HasProfilePathSource 报告这个 Guard 有没有装来源（来源字段不导出，接线用例靠它断言）。
func (g *Guard) HasProfilePathSource() bool {
	return g.profilePathSrc != nil
}

// pathJudgedTools 是闸门要判的工具集合，按「路径从哪个字段来」分组。
// 不在表里的工具直接跳过：参数里没有可指路的字段，多读一次库只是白花开销。
var (
	pathCommandTools = map[string]bool{
		"Bash":       true, // command
		"Monitor":    true, // command；与 Bash 同一个执行底层（后台 Spawn），绕开它等于留后台入口
		"shell_open": true, // command
		"shell_send": true, // text
	}
	pathFileTools = map[string]bool{
		"Read": true, "Write": true, "Edit": true, "MultiEdit": true, // file_path
	}
	// 读类工具会递归读整个 path：把 path 指到禁用目录的上级就能读到里面，所以要加祖先判定。
	pathReadDirsTools = map[string]bool{
		"LS": true, "Glob": true, "Grep": true, // path
	}
)

// profilePathGate 判「这次调用会不会碰到当前档位禁用的技能/MCP 文件」。
// 第二个返回值的语义与 scopeGate 相同：true 只表示「这里已给出最终结果」。
func (g *Guard) profilePathGate(ctx context.Context, ev hook.Event) (hook.Result, bool) {
	if g.profilePathSrc == nil {
		return hook.Result{}, false
	}
	isCommand := pathCommandTools[ev.ToolName]
	isFile := pathFileTools[ev.ToolName]
	isReadDir := pathReadDirsTools[ev.ToolName]
	if !isCommand && !isFile && !isReadDir {
		return hook.Result{}, false
	}
	paths, err := g.profilePathSrc.DisabledPaths(ctx)
	if err != nil {
		// 读不到禁用清单不等于没有禁用项：按拒绝处理，与范围闸门的 fail-closed 同口径。
		return g.denyDisabledPath(ctx, ev, "档位的禁用清单解析失败："+err.Error(), ""), true
	}
	if len(paths.Roots) == 0 {
		return hook.Result{}, false
	}

	cands := PathCandidates(ev.ToolName, ev.Input)
	bases := append([]string(nil), paths.Bases...)
	// judge 判一个候选：绝对写法直接比对；相对写法拼上给定基准再比。
	judge := func(cand string, resolveBases []string) (string, string, bool) {
		abs := NormalizePath(cand)
		if abs == "" {
			// 相对候选：对每个基准目录都试一次。
			for _, base := range resolveBases {
				resolved := normalizeRelative(base, cand)
				if resolved == "" {
					continue
				}
				if root, ok := pathInsideAnyRoot(paths.Roots, resolved); ok {
					return disabledPathReason(paths.Profile, root, resolved), resolved, true
				}
				if isReadDir {
					if root, ok := firstAncestorRoot(paths.Roots, resolved); ok {
						return disabledPathReason(paths.Profile, root, resolved), resolved, true
					}
				}
			}
			return "", "", false
		}
		if root, ok := pathInsideAnyRoot(paths.Roots, abs); ok {
			return disabledPathReason(paths.Profile, root, abs), abs, true
		}
		// 「读类」工具把 path 指到禁用目录的上级时会自己递归进去读；Bash/Read 不会
		// （cat 一个目录读不出子目录内容），所以只有读类工具加这条。
		if isReadDir {
			if root, ok := firstAncestorRoot(paths.Roots, abs); ok {
				return disabledPathReason(paths.Profile, root, abs), abs, true
			}
		}
		return "", "", false
	}

	switch {
	case isFile || isReadDir:
		// 文件类工具的 file_path / path 只按本次 run 的真实 cwd 解析（search.go:204-211、
		// ls.go:42-48 都只这一层）。基准里混着任务目录的各级祖先，拿它们挨个试会把
		// `path:"."` 解析成 E:\ARTEX 再判成「禁用目录的祖先」——模型只是要搜自己的
		// 当前目录却拿到拒绝，理由点名的还是它没访问过的路径。
		if cwd := strings.TrimSpace(paths.Cwd); cwd != "" {
			bases = []string{cwd}
		} else if len(bases) > 1 {
			bases = bases[:1] // 没拿到真实 cwd 时只用最深的那个，理由同上
		}
	case isCommand:
		// 命令里的显式目录（cd / pushd 的目标、--directory 一类选项）既是相对路径的基准，
		// 本身也要与 Roots 比：`cd /e/ARTEX/skills/fofa-src` 单独成句就该被拦。
		text := commandText(ev.ToolName, ev.Input)
		explicit := append([]string(nil), cdTargets(text, bases)...)
		explicit = append(explicit, dirOptionTargets(text, bases)...)
		if len(explicit) > 0 {
			for _, target := range explicit {
				if root, ok := pathInsideAnyRoot(paths.Roots, target); ok {
					reason := disabledPathReason(paths.Profile, root, target)
					return g.denyDisabledPath(ctx, ev, reason, target), true
				}
			}
			bases = append(bases, explicit...)
		}
		// 裸文件名（`python fofa.py`）不含分隔符，两路抽取都看不到它；只有显式目录
		// （cd / --directory）能给出确定的解析基准，所以只按它们解析——按任务目录的各级
		// 祖先解析会把 `echo fofa-src` 这类无关词也判成命中。
		for _, cand := range bareCommandTokens(text) {
			if reason, hit, blocked := judge(cand, explicit); blocked {
				return g.denyDisabledPath(ctx, ev, reason, hit), true
			}
		}
	}

	for _, cand := range cands {
		if reason, hit, blocked := judge(cand, bases); blocked {
			return g.denyDisabledPath(ctx, ev, reason, hit), true
		}
	}
	return hook.Result{}, false
}

// pathInsideAnyRoot 返回第一个被候选命中的禁用根。
func pathInsideAnyRoot(roots []ProfilePathRoot, cand string) (ProfilePathRoot, bool) {
	for _, root := range roots {
		if PathUnder(root.Path, cand) {
			return root, true
		}
	}
	return ProfilePathRoot{}, false
}

// firstAncestorRoot 返回第一个「cand 是它的祖先」的禁用根（读类工具的递归读入口）。
func firstAncestorRoot(roots []ProfilePathRoot, cand string) (ProfilePathRoot, bool) {
	for _, root := range roots {
		if PathAncestorOf(root.Path, cand) {
			return root, true
		}
	}
	return ProfilePathRoot{}, false
}

// disabledPathReason 拼拒绝理由：写明被禁的是哪个技能或 MCP、当前档位、命中的路径。
// 三件事缺一不可——只写「禁止访问」会让模型当成目标侧拦截，换个写法接着试。
func disabledPathReason(profile string, root ProfilePathRoot, hit string) string {
	kind := root.Kind
	if kind == "" {
		kind = "技能或 MCP"
	}
	var b strings.Builder
	b.WriteString(kind)
	b.WriteString("「")
	b.WriteString(root.Label)
	b.WriteString("」")
	if strings.TrimSpace(profile) != "" {
		b.WriteString("在当前档位（")
		b.WriteString(profile)
		b.WriteString("）")
	} else {
		b.WriteString("在当前档位")
	}
	b.WriteString("被禁用，不允许直接读取或运行它的文件：")
	b.WriteString(hit)
	return b.String()
}

// denyDisabledPath 是路径闸门的拒绝落点：与 guard.go 的 deny 分支同一手法——审计记
// block，有拦截器时再落一条 denied 到拦截历史（否则历史页看不到这些拒绝）。
func (g *Guard) denyDisabledPath(ctx context.Context, ev hook.Event, reason, hit string) hook.Result {
	if g.interceptor != nil {
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx),
			intercept.Decision{Action: "deny", Message: reason},
			ev.ToolName, historySafeInput(ev.Input), "denied")
	}
	return g.block(ev.ToolName, systemBlockMessage(reason), hit)
}

// commandText 取命令类工具的可执行文本。
//
// shell_send 的载荷不止 text：SDK 按 text → submit → keys → hex → paste 的顺序拼成一段
// 写入 ptmx 的字节流（.custom/norma/tool/shell_tools.go:206-229），paste 原样写进去、
// hex 逐字节解码、keys 解成具名控制键的字节（namedKeys，见 shell_session.go:418-442；
// space / tab / enter 是真实分隔符）。只判 text 等于给同一个工具留几路等价写法，所以这里
// 把能携带命令文本的四路（text、keys、hex、paste）拼起来一起抽。
func commandText(toolName string, input []byte) string {
	switch toolName {
	case "shell_send":
		var in struct {
			Text  string   `json:"text"`
			Keys  []string `json:"keys"`
			Hex   []string `json:"hex"`
			Paste string   `json:"paste"`
		}
		_ = json.Unmarshal(input, &in)
		var b strings.Builder
		b.WriteString(in.Text)
		// keys 紧接在 text 之后（SDK 的 text → submit → keys 顺序）：space / tab 是真实
		// 分隔符，插分隔符会把 `cd` + space + 目录这种写法拆开，cd 目标就抽不出来了。
		for _, k := range in.Keys {
			if v, ok := keyBytes(k); ok {
				b.WriteString(v)
			}
		}
		if len(in.Hex) > 0 {
			b.WriteString("\n")
			b.Write(hexBytes(in.Hex))
		}
		if in.Paste != "" {
			b.WriteString("\n")
			b.WriteString(in.Paste)
		}
		return b.String()
	default:
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(input, &in)
		return in.Command
	}
}

// shellSendKeys 是 shell_send 的 keys 能产生的字节（与 SDK 的 keyToBytes 同口径：
// 具名键、ctrl+字母；未知按键 SDK 直接报错不发，这里也跳过）。
var shellSendKeys = map[string]string{
	"enter": "\r", "return": "\r", "tab": "\t", "esc": "\x1b", "escape": "\x1b",
	"backspace": "\x7f", "space": " ", "up": "\x1b[A", "down": "\x1b[B",
	"right": "\x1b[C", "left": "\x1b[D", "home": "\x1b[H", "end": "\x1b[F",
	"pageup": "\x1b[5~", "pagedown": "\x1b[6~", "delete": "\x1b[3~", "insert": "\x1b[2~",
}

func keyBytes(k string) (string, bool) {
	k = strings.ToLower(strings.TrimSpace(k))
	if v, ok := shellSendKeys[k]; ok {
		return v, true
	}
	if strings.HasPrefix(k, "ctrl+") && len(k) == 6 {
		c := k[5]
		switch {
		case c >= 'a' && c <= 'z':
			return string([]byte{c & 0x1f}), true
		case c == '[':
			return "\x1b", true
		case c == '\\':
			return "\x1c", true
		}
	}
	return "", false
}

// hexBytes 把 shell_send 的 hex 数组解码成字节（与 SDK 的 hexToBytes 同口径：
// 可带 0x 前缀，解析失败的元素丢弃）。
func hexBytes(items []string) []byte {
	var out []byte
	for _, h := range items {
		h = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "0x")
		if v, err := strconv.ParseUint(h, 16, 8); err == nil {
			out = append(out, byte(v))
		}
	}
	return out
}

// cdTargets 从命令文本里抽出「切换目录」的目标，作为相对路径的额外基准。
// 绝对目标直接归一返回；相对目标逐个拼上已有基准再归一——两种写法都要能落到真实目录，
// 否则 `cd ../../skills && cat fofa-src/SKILL.md` 这类句子就绕过去了。
//
// cd 的写法不止一种，任何一种漏掉都等于开一条绕法：
//   - 选项：`cd -P <dir>`、`cd -- <dir>`（`-P` 是 Git Bash 里最常用的，`--` 用来结束选项）；
//   - 包装：`builtin cd`、`command cd`、反斜杠转义的 `\cd`、前置赋值 `FOO=1 cd`；
//   - 句式：`if cd <dir>; then …`、`{ cd <dir>; …; }`、子壳 `(cd <dir>; …)`；
//   - 另一层 shell：`bash -c 'cd <dir> && …'`（内层文本被同一个词法器摊平成词）。
//
// 所以这里不用「行首是不是 cd」判，而是用 bash 的词法规则把整行摊成词（引号拼接、转义、
// ANSI-C 引用都在词法阶段就消掉，见 shellWords），再在词序列里找 cd/pushd，跳过选项后
// 取下一个词。词法摊平顺带解决了两件事：内层 shell 的 cd 与后面的相对路径变成同一序列
// 里的相邻词（不需要递归解析 -c 的脚本），以及 `fofa-src` 被引号拼开时（`fofa"-src"`）
// 拼回一个词。
//
// popd 不收目录（它回到目录栈里的上一个），从词序列里拿不到真实落点，不做处理。
func cdTargets(command string, bases []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	// 两个视图并集：shellWords 是 bash 词法（引号拼接、转义、内层 shell 都摊平），
	// rawTokens 是在引号与分隔符处切开的原始写法。只有并集才两头都不漏：
	//   - `E:\ARTEX\skills` 在 bash 里反斜杠会被吃掉（真跑不通），但 `print(open('a.py'))`
	//     里的 `a.py` 只有按原始切词才看得见；
	//   - `E:/ARTEX/ski"lls"/…` 只有按词法才拼得回一个词。
	// 并集只会多比几次，不会放宽判定。
	for _, view := range [][]string{shellWords(command), rawTokens(command)} {
		collectCdTargets(view, bases, add)
	}
	return out
}

// collectCdTargets 在一个词序列里找 cd / pushd，把它的目标换算成绝对路径交给 add。
func collectCdTargets(words []string, bases []string, add func(string)) {
	for i := 0; i < len(words); i++ {
		// `\cd` 的转义在词法阶段已吃掉，这里只剩 cd；原始视图里还带着，剥一次。
		verb := strings.TrimPrefix(words[i], `\`)
		if verb != "cd" && verb != "pushd" {
			continue
		}
		var dir string
		for j := i + 1; j < len(words); j++ {
			w := words[j]
			if isShellOperator(w) {
				break // `cd` 后面就是分隔符：没有目录参数（cd 回家、pushd 交换栈顶）
			}
			if strings.HasPrefix(w, "-") {
				continue // -P / -L / -- / -
			}
			dir = w
			break
		}
		if dir == "" {
			continue
		}
		if abs := NormalizePath(dir); abs != "" {
			add(abs)
			continue
		}
		for _, base := range bases {
			if resolved := normalizeRelative(base, dir); resolved != "" {
				add(resolved)
			}
		}
	}
}

// rawTokens 按空白、引号、分隔符把命令切成原始词（不做任何转义与拼接还原）。
// 它补的是词法视图看不见的东西：`python -c "print(open('fofa.py').read())"` 里的
// `fofa.py` 在词法视图里整段是一个词，只有这里会把它单独切出来。
func rawTokens(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', '"', '\'', '`', ';', '|', '&', '<', '>', '(', ')', ',':
			return true
		}
		return false
	})
}

// isShellOperator 报告一个词是不是 shell 的操作符记号（shellWords 单独产出的那些）。
func isShellOperator(w string) bool {
	switch w {
	case ";", "|", "&", "&&", "||", "(", ")", "{", "}", "<", ">", "\n":
		return true
	}
	return false
}

// shellWords 按 bash 的词法规则把一行命令摊成词：引号（`'…'`、`"…"`、`$'…'`）在词法阶段
// 被消掉、相邻的引号段直接拼成一个词、反斜杠转义还原成被转义的字符；操作符与空白各自
// 切词。
//
// 为什么必须真的做词法而不是按字符删引号：bash 里 `E:/ARTEX/ski"lls"/fofa-src/SKILL.md`
// 就是 `E:/ARTEX/skills/fofa-src/SKILL.md`（本轮实测可读），`$'…\x66ofa-src…'` 也是同一个
// 目录。只删引号的写法会在引号处断开，归一后多出路径段，判定落空。
//
// 反斜杠加换行是续行，整对去掉（双引号里同样，单引号里是字面量）：`fofa-\<换行>src` 就是
// fofa-src。
//
// 变量：同一条命令里赋过值、且取值确定的变量（`D=/e/ARTEX/skills; cat $D/fofa-src/SKILL.md`）
// 按 bash 的规则展开——不带引号与双引号里的 $D / ${D} 换成赋的值，单引号里原样保留。取值不准的
// 赋值不记，后面的 $D 也就原样留着，由 NormalizePath 拒绝（见 shellVars）。内层 shell
// （bash -c）是子进程，只继承 export 过的。环境里带来的变量（$HOME、$PWD）不知道取值，不展开。
func shellWords(s string) []string {
	vars := newShellVars()
	return flattenShellScripts(shellWordsOnce(s, vars), 0, vars)
}

// shellScriptsDepth 是 `bash -c` 套 `bash -c` 的摊平上限。真出现的层数不会超过两三层，
// 有界是为了让「恶意构造的嵌套引号」不会把词法步数炸开。
const shellScriptsDepth = 4

// shellNames 是「带 -c 执行脚本文本」的解释器名：模型再套一层 shell 与直接写命令完全
// 等价（`.custom/norma/tool/task.go` 在本机就用 bash -c），所以内层脚本必须按同一套规则
// 摊开再判。
var shellNames = map[string]bool{
	"bash": true, "sh": true, "dash": true, "zsh": true, "ksh": true, "ash": true,
}

// flattenShellScripts 把 `bash -c '<脚本>'` 里的脚本再摊成词并就地替换那一个词。
// 只展开紧跟在 `-c` 之后、且 `-c` 前面是已知 shell 名的那个词——不然
// `"E:/ARTEX2/skills/a b"` 这种带空格的合法路径词会被误切。
//
// 展开后的词序列用 `;` 与前后隔开：内层脚本是独立的一段命令，不能让它第一个词被当成
// 外层 `-c` 的参数（例如 `bash -c 'cd /x && …'` 里的 `cd` 若直接接在外层 `-c` 后面，
// 词序上仍是对的，但 `bash -c 'nmap' && cd …` 这类混排会把两边的词粘起来）。
func flattenShellScripts(words []string, depth int, outer *shellVars) []string {
	if depth >= shellScriptsDepth {
		return words
	}
	out := make([]string, 0, len(words))
	for i := 0; i < len(words); i++ {
		out = append(out, words[i])
		if words[i] != "-c" || i < 1 || !shellNames[strings.TrimPrefix(words[i-1], `\`)] || i+1 >= len(words) {
			continue
		}
		script := words[i+1]
		if !strings.ContainsAny(script, " \t;|&()\n<>") {
			continue // 单条命令（`bash -c cat`）摊开收益为零
		}
		out = append(out, ";")
		inner := outer.child() // 内层 shell 是子进程，只看得到导出的变量
		out = append(out, flattenShellScripts(shellWordsOnce(script, inner), depth+1, inner)...)
		out = append(out, ";")
		i++ // 脚本词已展开替换
	}
	return out
}

// shellVars 是同一条命令里赋过值、取值确定的变量（bash 语义的一个确定子集）。只用来把
// `$D/fofa-src/SKILL.md` 这种写法还原成确定的落点；还原不了的写法原样保留、判不出落点，
// 方向是放行，所以这里的取舍只会少拦、不会多拦。
type shellVars struct {
	vals     map[string]string
	exported map[string]bool
}

func newShellVars() *shellVars {
	return &shellVars{vals: map[string]string{}, exported: map[string]bool{}}
}

// set 记一个赋值。取值不准的不记，同名变量之前记下的值一并作废：值里还有变量或命令替换
// （$X、`…`）、带通配字符，或者开头是 ~（bash 会做波浪线展开）。
func (v *shellVars) set(name, val string, exported bool) {
	determinate := val == "" || (!strings.ContainsAny(val, "$`*?[") && !strings.HasPrefix(val, "~"))
	if determinate {
		v.vals[name] = val
	} else {
		delete(v.vals, name)
	}
	if exported {
		v.exported[name] = true
	}
}

func (v *shellVars) markExported(name string) {
	v.exported[name] = true
}

// child 是内层 shell 能看到的变量：只有导出过的那些。
func (v *shellVars) child() *shellVars {
	c := newShellVars()
	for name := range v.exported {
		if val, ok := v.vals[name]; ok {
			c.vals[name] = val
			c.exported[name] = true
		}
	}
	return c
}

// isAssignBuiltin 是后面跟赋值、且赋值会留在当前 shell 里的内建。env 不算：它的赋值只给
// 后面那一条命令用，当前 shell 里再写 $D 是空的。
var assignBuiltins = map[string]bool{
	"export": true, "declare": true, "typeset": true, "readonly": true, "local": true,
}

func isAssignBuiltin(w string) bool { return assignBuiltins[w] }

func isShellNameStart(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// isShellName 报告 s 是不是合法的变量名（字母或下划线开头，后面是字母、数字、下划线）。
func isShellName(s string) bool {
	if s == "" || !isShellNameStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		b := s[i]
		if !isShellNameStart(b) && !(b >= '0' && b <= '9') {
			return false
		}
	}
	return true
}

// splitAssignment 把一个词拆成赋值：`NAME=value`，第一个等号前面必须是合法变量名。
func splitAssignment(w string) (name, val string, ok bool) {
	eq := strings.IndexByte(w, '=')
	if eq <= 0 || !isShellName(w[:eq]) {
		return "", "", false
	}
	return w[:eq], w[eq+1:], true
}

// expandShellVar 展开文本 s 在位置 i（指向 `$`）上的 `$NAME` / `${NAME}`，返回值与展开之后的
// 下标。只有 vars 里记着这个变量、且写法是这两种最简形式时才返回 ok：`${D:-x}`、`${D%/*}`、
// `$1`、`$(…)` 这些保持原样。
func expandShellVar(s string, i int, vars *shellVars) (val string, next int, ok bool) {
	if vars == nil || i+1 >= len(s) || s[i] != '$' {
		return "", 0, false
	}
	var name string
	j := i + 1
	if s[j] == '{' {
		end := strings.IndexByte(s[j:], '}')
		if end < 0 {
			return "", 0, false
		}
		name = s[j+1 : j+end]
		j += end + 1
	} else {
		if !isShellNameStart(s[j]) {
			return "", 0, false
		}
		for j < len(s) && (isShellNameStart(s[j]) || (s[j] >= '0' && s[j] <= '9')) {
			j++
		}
		name = s[i+1 : j]
	}
	if !isShellName(name) {
		return "", 0, false
	}
	val, ok = vars.vals[name]
	if !ok {
		return "", 0, false
	}
	return val, j, true
}

// shellWordsOnce 是单层词法：不处理内层 shell 的脚本文本。vars 是本层能看到的变量，词法过程
// 里顺带记下新的赋值，所以同一行里先赋值后引用的变量（`X=/a; D=$X/b; cat $D`）能一路展开。
func shellWordsOnce(s string, vars *shellVars) []string {
	var out []string
	var cur strings.Builder
	inWord := false
	// 赋值上下文：行首、操作符之后、另一个赋值之后，或 export / declare 一类内建之后。只有在这
	// 里面 `NAME=value` 才是赋值；`echo D=/x` 里的 D=/x 只是普通参数。exporting 表示当前在内建
	// export 之后（或带 -x 的 declare），这期间的赋值与裸变量名都要标成导出。
	assignCtx, exporting := true, false
	flush := func() {
		if !inWord {
			return
		}
		w := cur.String()
		out = append(out, w)
		cur.Reset()
		inWord = false
		switch {
		case !assignCtx:
		case isAssignBuiltin(w):
			exporting = w == "export"
		case strings.HasPrefix(w, "-"):
			// export -n、declare -x 一类的选项：还停在赋值上下文里；-x 是导出。
			if strings.Contains(w, "x") {
				exporting = true
			}
		case exporting && isShellName(w):
			vars.markExported(w) // export D：把前面赋过值的 D 标成导出
		default:
			if name, val, ok := splitAssignment(w); ok {
				vars.set(name, val, exporting)
				return
			}
			assignCtx, exporting = false, false
		}
	}
	// operator 收掉当前词并落一个操作符记号；操作符之后又是赋值上下文。
	operator := func(op string) {
		flush()
		out = append(out, op)
		assignCtx, exporting = true, false
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case ' ', '\t', '\r':
			flush()
		case '\n', ';', '|', '&', '(', ')', '{', '}', '<', '>':
			// `&&` / `||` 合成一个记号，其余单字符各自成记号；这里只要「是操作符」这个性质。
			if (c == '&' || c == '|') && i+1 < len(s) && s[i+1] == c {
				i++
				operator(string([]byte{c, c}))
				continue
			}
			operator(string(c))
		case '\'':
			// 单引号里没有转义也没有展开：$D 就是字面量。
			inWord = true
			for i++; i < len(s) && s[i] != '\''; i++ {
				cur.WriteByte(s[i])
			}
		case '"':
			inWord = true
			for i++; i < len(s); i++ {
				d := s[i]
				if d == '"' {
					break
				}
				// 双引号里只有 \$ \` \" \\ 是转义，其余反斜杠保留（与 bash 同）。
				if d == '\\' && i+1 < len(s) {
					if n := s[i+1]; n == '"' || n == '\\' || n == '$' || n == '`' {
						i++
						cur.WriteByte(n)
						continue
					}
					if s[i+1] == '\n' {
						i++ // 续行：双引号里反斜杠加换行同样整对去掉
						continue
					}
				}
				if d == '$' {
					if val, next, ok := expandShellVar(s, i, vars); ok {
						cur.WriteString(val)
						i = next - 1
						continue
					}
				}
				cur.WriteByte(d)
			}
		case '\\':
			if i+1 < len(s) && s[i+1] == '\n' {
				i++ // 续行：反斜杠加换行整对去掉，这个词跨行接着写
				continue
			}
			inWord = true
			if i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			}
		case '$':
			// `$'…'` 是 ANSI-C 引用：里面的 \xHH / \n / \t 等会被解码成字节。
			if i+2 < len(s) && s[i+1] == '\'' {
				inWord = true
				cur.WriteString(ansiCString(s, &i))
				continue
			}
			if val, next, ok := expandShellVar(s, i, vars); ok {
				inWord = true
				cur.WriteString(val)
				i = next - 1
				continue
			}
			inWord = true
			cur.WriteByte(c)
		default:
			inWord = true
			cur.WriteByte(c)
		}
	}
	flush()
	return out
}

// ansiCString 解码 `$'…'`：i 指向 `$`，返回解码结果并把 i 推到最后那个 `'` 上。
func ansiCString(s string, i *int) string {
	var b []byte
	*i += 2 // 跳过 $'
	for ; *i < len(s) && s[*i] != '\''; *i++ {
		if s[*i] != '\\' || *i+1 >= len(s) {
			b = append(b, s[*i])
			continue
		}
		*i++
		switch c := s[*i]; c {
		case 'n':
			b = append(b, '\n')
		case 't':
			b = append(b, '\t')
		case 'r':
			b = append(b, '\r')
		case 'a':
			b = append(b, 0x07)
		case 'b':
			b = append(b, 0x08)
		case 'f':
			b = append(b, 0x0c)
		case 'v':
			b = append(b, 0x0b)
		case 'e':
			b = append(b, 0x1b)
		case 'x':
			v, n := 0, 0
			for n < 2 && *i+1 < len(s) && hexDigit(s[*i+1]) >= 0 {
				*i++
				v = v*16 + hexDigit(s[*i])
				n++
			}
			if n > 0 {
				b = append(b, byte(v))
			} else {
				b = append(b, 'x')
			}
		default:
			b = append(b, c)
		}
	}
	return string(b)
}

func hexDigit(b byte) int {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'a' && b <= 'f':
		return int(b-'a') + 10
	case b >= 'A' && b <= 'F':
		return int(b-'A') + 10
	}
	return -1
}

// normalizeRelative 把相对候选拼到基准目录上并归一。基准或候选归一不成绝对路径时返回空。
func normalizeRelative(base, cand string) string {
	baseAbs := NormalizePath(base)
	if baseAbs == "" {
		return ""
	}
	rel := strings.Trim(strings.Trim(strings.TrimSpace(cand), `"'`+"`"), "/\\")
	if rel == "" {
		return ""
	}
	joined := baseAbs + "/" + strings.ReplaceAll(rel, `\`, "/")
	return NormalizePath(joined)
}

// NormalizePath 把各种写法归一成可比对的绝对路径：\ 与 / 等价，消掉 . 与 ..，
// Windows 下不区分大小写，Git Bash 的 /e/ARTEX/... 换成 e:\ARTEX\...。
// 不是绝对路径（URL、纯单词、含变量、相对路径）时返回空串。
//
// 归一按 Windows 的词法规则做，因为「闸门放行但 Windows 能打开」就是漏判。三处与
// path.Clean 不同：
//   - `..` 停在盘根，不往盘符上面走：`E:/..` 是 `E:\`，不是相对串（path.Clean 会
//     把盘符吃掉，变成 ".."，随后被当成非绝对路径放行）；
//   - `E://...` 是盘符加冗余分隔符，不是协议头（只有多字母 scheme 才算 URL）；
//   - 每个路径段末尾的点与空格被 Windows 静默去掉：`fofa-src.` 与 `fofa-src` 是同一个
//     目录，不消尾点就等于给 `fofa-src./` 留一条绕法。
//
// 返回的形状统一成小写、正斜杠、无尾分隔符（盘根归一成 "e:"），这样 PathUnder /
// PathAncestorOf 只需要按 "/" 切段。
func NormalizePath(p string) string {
	s := strings.TrimSpace(p)
	s = strings.Trim(s, `"'`+"`")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// 含变量的写法没有确定的本地落点：不猜。
	if strings.ContainsAny(s, "$%`") {
		return ""
	}
	s = strings.ReplaceAll(s, `\`, "/")
	// Git Bash 的盘符写法 /e/ARTEX/... → e:/ARTEX/...
	if len(s) >= 3 && s[0] == '/' && isASCIILetter(s[1]) && s[2] == '/' {
		s = s[1:2] + ":" + s[2:]
	}
	// URL：`scheme://`。单字母 + `://` 是盘符加冗余分隔符（`E://`），不是协议。
	if i := strings.Index(s, "://"); i >= 0 {
		if !(i == 1 && isASCIILetter(s[0])) {
			return ""
		}
	}
	if strings.HasPrefix(s, "//") {
		return ""
	}
	// POSIX 绝对路径在 Linux 部署上就是真实落点，不能因为不是盘符就丢掉。
	// pathSegments 会把开头的空段当根；Windows 的分支仍保留下面的词法语义。
	if strings.HasPrefix(s, "/") {
		clean := path.Clean(s)
		if clean == "." || strings.HasPrefix(clean, "../") || clean == ".." {
			return ""
		}
		return clean
	}
	// Windows 的「无根盘符」写法 `E:ARTEX/skills` 是 E 盘当前目录下的相对路径。Git Bash 的
	// cd 把它落在 /e/ARTEX/skills（本轮实测 `bash -c 'cd E:ARTEX/skills; pwd'` → /e/ARTEX/skills），
	// 与 `E:/ARTEX/skills` 同一落点。这里按盘根补分隔符再归一；不能当成「非绝对路径」丢掉，
	// 否则 `cd E:ARTEX/skills && cat fofa-src/SKILL.md` 整条链都不产生候选。
	if len(s) >= 2 && isASCIILetter(s[0]) && s[1] == ':' && (len(s) == 2 || s[2] != '/') {
		s = s[:2] + "/" + s[2:]
	}
	if len(s) < 3 || !isASCIILetter(s[0]) || s[1] != ':' || s[2] != '/' {
		return ""
	}
	drive := strings.ToLower(s[:1])
	segs := strings.Split(s[3:], "/")
	out := make([]string, 0, len(segs))
	for _, seg := range segs {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			// 已在盘根：`E:/..` 仍是 `E:\`，不再往上退。
			continue
		}
		// Windows 忽略路径段末尾的点与空格。
		seg = strings.TrimRight(seg, ". ")
		if seg == "" {
			continue
		}
		out = append(out, strings.ToLower(seg))
	}
	if len(out) == 0 {
		return drive + ":"
	}
	return drive + ":/" + strings.Join(out, "/")
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// pathSegments 归一后按 "/" 切段；空串 → nil。
func pathSegments(normalized string) []string {
	if normalized == "" {
		return nil
	}
	return strings.Split(normalized, "/")
}

// PathUnder 报告 cand 是否落在 root 之内：等于 root，或在 root 之下（按路径段比，
// 不看字符串前缀——`fofa-src-v2` 不能算在 `fofa-src` 里）。
func PathUnder(root, cand string) bool {
	r, c := NormalizePath(root), NormalizePath(cand)
	if r == "" || c == "" {
		return false
	}
	rs, cs := pathSegments(r), pathSegments(c)
	if len(cs) < len(rs) {
		return false
	}
	for i := range rs {
		if rs[i] != cs[i] {
			return false
		}
	}
	return true
}

// PathAncestorOf 报告 cand 是否是 root 的祖先（严格在 root 之上），用于「列目录/搜内容」
// 把 path 指到禁用目录的上一级再递归进去的读类工具。
func PathAncestorOf(root, cand string) bool {
	r, c := NormalizePath(root), NormalizePath(cand)
	if r == "" || c == "" {
		return false
	}
	rs, cs := pathSegments(r), pathSegments(c)
	if len(cs) >= len(rs) {
		return false
	}
	for i := range cs {
		if cs[i] != rs[i] {
			return false
		}
	}
	return true
}

// PathCandidates 从一次工具调用的入参里抽出可能是路径的字符串。
// 只认六个工具族的路径字段；其它工具返回 nil（闸门不会问它们）。
func PathCandidates(toolName string, input []byte) []string {
	switch {
	case pathCommandTools[toolName]:
		return commandPathCandidates(commandText(toolName, input))
	case pathFileTools[toolName]:
		var in struct {
			FilePath string `json:"file_path"`
		}
		_ = json.Unmarshal(input, &in)
		if strings.TrimSpace(in.FilePath) == "" {
			return nil
		}
		return []string{in.FilePath}
	case pathReadDirsTools[toolName]:
		var in struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(input, &in)
		if strings.TrimSpace(in.Path) == "" {
			return nil
		}
		return []string{in.Path}
	}
	return nil
}

// commandPathCandidates 两路并用地抽命令文本里的路径：绝对路径整段扫描（不按词切，
// `open('E:/…').read()` 这种夹在引号括号里的也算），加上按词法摊平后的词里的相对路径。
// 候选多不是问题——多出来的只是多比几次，不会放宽判定。
func commandPathCandidates(command string) []string {
	if strings.TrimSpace(command) == "" {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	// 每个候选都配上「去掉反斜杠转义」的形态：bash 里 `fofa\-src` 与 `fofa-src` 是同一个
	// 路径，只留原文会让归一后多出 `fofa\-src` 这一段而判不中（.custom/norma/tool/task.go
	// 在 Windows 上就是 bash -c）。多一个候选只是多比几次，不会放宽判定。
	addVariants := func(v string) {
		add(v)
		if u := bashUnescape(v); u != v {
			add(u)
		}
	}
	for _, abs := range scanAbsolutePaths(command) {
		addVariants(abs)
	}
	// 相对候选走两个视图的并集（理由与 cdTargets 相同）：shellWords 负责把引号拼接的路径
	// 拼回一个词、把 `$'…\x66…'` 解码；rawTokens 负责切出藏在引号里的裸文件名。
	for _, tok := range shellWords(command) {
		if isRelativePathToken(tok) {
			addVariants(tok)
		}
	}
	for _, tok := range rawTokens(command) {
		if isRelativePathToken(tok) {
			addVariants(tok)
		}
	}
	return out
}

// bashUnescape 还原 bash 的反斜杠转义：`\x` 变成 `x`（`\\` 变成一个 `\`）。
// 只用于命令文本——文件类工具的 file_path 是原样交给 os 的，不含 shell 转义。
func bashUnescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// bareCommandTokens 抽命令里「裸文件名」形态的词（`python fofa.py`、`cat SKILL.md`）：
// 不含分隔符所以两路路径抽取都看不见它，但它照样能让解释器跑起一个被禁的脚本。
// 只认不带 / \ 的词、必须含点、不是选项，且行首的命令名（python/node/cat）没点自然被排除。
//
// 返回的词**只在命令里有显式目录**（cd / pushd / --directory 的目标）时才拿来判：
// 裸文件名没有确定的落点，只有显式目录能把它钉到真实路径上，否则 `echo a.txt` 这类
// 无关词会被按任务目录的各级祖先展开成误判。
func bareCommandTokens(command string) []string {
	var out []string
	seen := map[string]bool{}
	// 两个视图并集：词法视图吃掉引号拼接，原始视图切出引号里的裸文件名。
	var views []string
	views = append(views, shellWords(command)...)
	views = append(views, rawTokens(command)...)
	for _, tok := range views {
		t := tok
		if t == "" || seen[t] {
			continue
		}
		if strings.HasPrefix(t, "-") || strings.ContainsAny(t, `/\`) {
			continue
		}
		if !strings.Contains(t, ".") || strings.Contains(t, "://") {
			continue
		}
		// 变量、通配与命令替换不是确定的文件名。
		if strings.ContainsAny(t, "$%`*?[]{}!") {
			continue
		}
		seen[t] = true
		out = append(out, t)
		if u := bashUnescape(t); u != t {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out
}

// dirOptionTargets 抽命令里「目录选项」的目标（`--directory X`、`--directory=X`、`-C X`、
// `-C=X`），与 cd 同一身份：它们决定后面的裸文件名与相对路径从哪算。
// `uv run --directory E:/ARTEX/mcp/fofa_MCP python fofa.py` 的生产形状就靠这条看到。
// 只认这三个：与 server 侧解析 MCP 参数里的脚本路径用的是同一组（server/profile_path_source.go
// 的 directoryArgs），多认别的选项只会扩大误报面。
func dirOptionTargets(command string, bases []string) []string {
	var out []string
	withValue := map[string]bool{"--directory": true, "-C": true}
	fields := shellWords(command)
	for i, f := range fields {
		val := ""
		if withValue[f] {
			if i+1 < len(fields) {
				val = fields[i+1]
			}
		} else {
			for opt := range withValue {
				if strings.HasPrefix(f, opt+"=") {
					val = strings.TrimPrefix(f, opt+"=")
					break
				}
			}
		}
		val = strings.Trim(val, `"'`+"`")
		if val == "" || strings.HasPrefix(val, "-") {
			continue
		}
		if abs := NormalizePath(val); abs != "" {
			out = append(out, abs)
			continue
		}
		for _, base := range bases {
			if resolved := normalizeRelative(base, val); resolved != "" {
				out = append(out, resolved)
			}
		}
	}
	return out
}

// pathTerminator 划定一段路径的结束：空白、引号、反引号、命令分隔符、重定向与括号。
func pathTerminator(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '"', '\'', '`', ';', '|', '&', '<', '>', '(', ')', ',':
		return true
	}
	return false
}

// scanAbsolutePaths 扫出命令文本里的绝对路径（盘符写法与 Git Bash 的 /盘符/ 写法）。
func scanAbsolutePaths(s string) []string {
	var out []string
	for i := 0; i < len(s); i++ {
		start := -1
		switch {
		case isASCIILetter(s[i]) && i+2 < len(s) && s[i+1] == ':' && (s[i+2] == '/' || s[i+2] == '\\'):
			// 盘符：前面不能紧贴字母数字（否则 `https://` 里的 `s:/` 会被误当成 S 盘）。
			if i > 0 {
				prev := s[i-1]
				if isASCIILetter(prev) || (prev >= '0' && prev <= '9') || prev == '_' || prev == ':' || prev == '/' || prev == '\\' {
					continue
				}
			}
			// 不把 `E://…` 当协议头排除：盘符后面跟两个分隔符在 Windows 与 Git Bash 里都是
			// 同一个落点（只多一个冗余分隔符），排除它就等于给这条写法留一条绕法。
			start = i
		case s[i] == '/' && i+2 < len(s) && isASCIILetter(s[i+1]) && s[i+2] == '/' && (i+3 >= len(s) || s[i+3] != '/'):
			// Git Bash 的 /e/ARTEX/...；前面不能紧贴路径字符（否则 `/x/a/b` 里会出现 `/a/b`）。
			if i > 0 {
				prev := s[i-1]
				if isASCIILetter(prev) || (prev >= '0' && prev <= '9') || prev == '_' || prev == '/' || prev == '\\' || prev == '.' || prev == '-' {
					continue
				}
			}
			start = i
		}
		if start < 0 {
			continue
		}
		end := start
		for end < len(s) && !pathTerminator(s[end]) {
			end++
		}
		out = append(out, s[start:end])
		i = end - 1
	}
	return out
}

// isRelativePathToken 报告一个词长得像相对路径：去掉首尾引号与 `-x=`/`--xxx=` 前缀后，
// 以 ./ ../ .\ ..\ 开头，或含 / \ 且不是 URL。
func isRelativePathToken(tok string) bool {
	tok = strings.Trim(tok, `"'`+"`")
	if tok == "" {
		return false
	}
	// 剥掉 --file=/x、-f=/x 这类前缀；短选项 -la 没有等号，不会被剥。
	if i := strings.IndexByte(tok, '='); i > 0 && strings.HasPrefix(tok, "-") {
		tok = tok[i+1:]
	}
	if tok == "" {
		return false
	}
	if strings.HasPrefix(tok, "./") || strings.HasPrefix(tok, "../") ||
		strings.HasPrefix(tok, `.\`) || strings.HasPrefix(tok, `..\`) {
		return true
	}
	lower := strings.ToLower(tok)
	if strings.Contains(lower, "://") || strings.HasPrefix(lower, "//") || strings.HasPrefix(lower, "\\\\") {
		return false
	}
	return strings.ContainsAny(tok, `/\`)
}
