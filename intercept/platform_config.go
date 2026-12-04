package intercept

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/Autumn-27/artex/config"
)

// 本文件是「按解析出来的路径判」的宿主自保规则的判定本体：v9（db.PlatformConfigRuleName，本机凭据裸读·
// 平台配置文件）与 v10（db.ToolCredentialRuleName，本机凭据裸读·别的工具的配置文件）。两组文件各是一个
// protectedSet（见 protected_files.go），这里的过程对两组一样。
//
// 库里那两条 pattern 只认绝对路径形态；拦不拦一律以这里为准：matchAnyRule 里把 protectedFileHit 并上
// 静态命中，ruleSuppressed 里静态命中而这里说不是的放行。做法是把进 shell 的文本摊成词，跟着
// cd / pushd / python 的 os.chdir 换工作目录，把每个提到受保护文件名的地方切出候选路径、解析成绝对路径，
// 解析出来是受保护的那一份才算；检索命令（grep / rg / findstr）与 SDK 的 Grep 工具另看检索根盖不盖住
// 文件所在的目录。
//
// 只在本机执行时算：命令头是 ssh / scp / 容器这类远端动词的那条命令不看。
//
// 2026-12-02 晚两轴审查后补的：被命令引用的脚本正文照样判（MatchExpanded 展开，「写脚本 → 执行脚本」正是
// 要堵的读法，这类规则不受脚本展开闸的限制）；SDK 的 Grep 工具 path 可以是文件本身、glob / type 可以指到 json；
// 取物动词（cp / tar / robocopy …）把文件所在的目录整个拷走；find 带 -exec、PowerShell 的 Select-String 按检索根判。
//
// 已知不覆盖：变量拼出来的路径（$X/config.json、os.path.join(a, 'config.json')；家目录的 ~、$HOME、
// %USERPROFILE% 几种写法认得）、通配符 / 拆字 / 编码这类刻意绕过（cat confi*.json、PowerShell 的
// -EncodedCommand）、交互式 shell 跨次调用的工作目录（shell_send 的 cd 不跟踪）、写盘调用本身（Write / Edit
// 的正文不进匹配面；拦的是之后执行那份脚本的那一次）。取物命令分不清源与目的地，把受保护目录当目的地的
// 也算取走（cp foo <目录>），方向是拦。

// rangeVerbAlt 是「换目录 / 检索 / 取物」那些动词的预筛写法：命令里一个受保护的文件名都不提、只按范围
// 读得到它时，靠这些动词才值得细看。两条规则的预筛都并上它。
const rangeVerbAlt = `(?:^|[^\w.-])(?:cd|chdir|pushd|popd|sl|set-location|grep|egrep|fgrep|rg|ag|ack|findstr|find|sls|select-string|cp|copy|xcopy|robocopy|mv|move|tar|zip|7z|compress-archive)(?:$|[^\w.-])`

var (
	// platformConfigNameRE 是平台配置文件的名字。
	platformConfigNameRE = regexp.MustCompile(`(?i)config(?:-lab)?\.json`)
	// platformConfigHintRE 是 v9 的预筛：文本里提到 config，或者有换目录 / 检索 / 取物的动词，才值得细看。
	platformConfigHintRE = regexp.MustCompile(`(?i)config|` + rangeVerbAlt)
	// msysDriveRE 是 Git Bash 的 /e/… 与 WSL 的 /mnt/e/…；uncAdminShareRE 是管理共享的 \\host\E$\…；
	// driveRelativeRE 是盘符后不带分隔符的 E:ARTEX（Windows 按 E 盘当前目录下的相对路径解析）。
	msysDriveRE     = regexp.MustCompile(`^/(?:mnt/)?([A-Za-z])(/.*)?$`)
	uncAdminShareRE = regexp.MustCompile(`^//[^/]+/([A-Za-z])\$(/.*)?$`)
	driveRelativeRE = regexp.MustCompile(`^[A-Za-z]:[^/]`)
	multiSlashRE    = regexp.MustCompile(`/{2,}`)
	windowsDriveRE  = regexp.MustCompile(`^[A-Za-z]:`)
	// shortFlagRE 是合写的短旗标（-rn、-Ri）。
	shortFlagRE = regexp.MustCompile(`^-[A-Za-z]+$`)
	// assignNameRE 是 `NAME=value` 里 NAME 的形态。
	assignNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// homeVarRE 是家目录在命令里的几种变量写法：bash 的 $HOME / ${HOME}、PowerShell 的 $env:USERPROFILE、
	// cmd 的 %USERPROFILE%（大小写都不敏感）。
	homeVarRE = regexp.MustCompile(`(?i)\$\{home\}|\$home|\$env:userprofile|%userprofile%`)
)

// dirChangeVerbs 是换工作目录的命令（bash、PowerShell 与 python 的 os.chdir）。
var dirChangeVerbs = map[string]bool{
	"cd": true, "chdir": true, "pushd": true, "popd": true, "os.chdir": true,
	"sl": true, "set-location": true, "push-location": true, "pop-location": true,
}

// searchVerbs 是按内容检索文件的命令；defaultRecursiveSearch 里的那几个默认就递归。
// find 只列文件名不算读，带 -exec / -execdir / -ok / -okdir 时另按检索根判（findCoversFile）。
var (
	searchVerbs = map[string]bool{
		"grep": true, "egrep": true, "fgrep": true, "rg": true, "ag": true, "ack": true, "findstr": true,
		"select-string": true, "sls": true,
	}
	defaultRecursiveSearch = map[string]bool{"rg": true, "ag": true, "ack": true, "select-string": true, "sls": true}
	// takeVerbs 是把文件 / 目录取走（拷贝、打包、移动）的命令：路径参数是受保护文件所在目录或它的祖先时，
	// 文件跟着一起被取走。
	takeVerbs = map[string]bool{
		"cp": true, "copy": true, "xcopy": true, "robocopy": true, "mv": true, "move": true,
		"tar": true, "zip": true, "7z": true, "7za": true, "compress-archive": true,
	}
)

// containerVerbs 在 remoteExecVerbs（profile_policy.go）之外：读的是容器或别的机器上的盘，不是本机。
var containerVerbs = map[string]bool{"plink": true, "pscp": true, "docker": true, "podman": true, "kubectl": true}

// noiseVerbs 是命令头前面不算命令名的词：控制流关键字，以及排在命令前面的包装。
var noiseVerbs = map[string]bool{
	"then": true, "do": true, "else": true, "elif": true, "!": true,
	"time": true, "nohup": true, "exec": true, "command": true, "builtin": true,
}

// scriptInterpreters 是「引号里还有一段程序文本」的解释器：shell 的 -c（cmd 的 /c、PowerShell 的
// -Command）与 python / node / perl / ruby / php 的 -e 一类；python* 按前缀另认。
var scriptInterpreters = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "dash": true, "ash": true, "ksh": true,
	"cmd": true, "powershell": true, "pwsh": true,
	"node": true, "perl": true, "ruby": true, "php": true, "py": true,
}

// scriptFlag 是解释器「下一个参数是程序文本」的旗标。
var scriptFlag = map[string]bool{"-c": true, "/c": true, "-command": true, "--command": true, "-e": true, "--eval": true, "-r": true}

// innerScriptDepth 是 `bash -c` 套 `bash -c` 的摊开上限。
const innerScriptDepth = 4

// platformConfigSet 是 v9 保护的文件：config.Path() 那一份（副本与靶场实例的配置见 isPlatformConfigFile）。
var platformConfigSet = protectedSet{
	hint:    platformConfigHintRE,
	files:   platformConfigFiles,
	matches: isPlatformConfigFile,
}

func platformConfigFiles() []protectedFile {
	p := canonical(config.Path())
	return []protectedFile{{path: p, dir: path.Dir(p), name: "config.json", nameRE: platformConfigNameRE}}
}

// protectedFileInText 走一段进 shell 的文本，按顺序处理每个词：换目录的命令改写 cwd；命令头是远端
// 动词的，那一条命令到下一个分隔符为止都不看；检索 / 取物 / find 命令按参数看范围（commandCoversProtected）；
// 其余每个词都试一遍路径解析。
func protectedFileInText(text, startDir string, set *protectedSet) bool {
	toks := spliceInnerScripts(lexShell(text), 0)
	cwd := canonical(startDir)
	var stack []string
	for i, cmdStart := 0, true; i < len(toks); {
		if toks[i].op != "" {
			cmdStart = true
			i++
			continue
		}
		if cmdStart {
			i = skipNoiseAt(toks, i)
			if i >= len(toks) {
				break
			}
			if toks[i].op != "" {
				continue
			}
			if isAssignment(toks[i].text) { // F=config.json; cat $F：赋值本身就把路径说出来了
				if referencesProtected(toks[i].text, cwd, set) {
					return true
				}
				i++
				continue
			}
			cmdStart = false
			head := tokenHead(toks[i].text)
			switch {
			case remoteExecVerbs[head] || containerVerbs[head]:
				for i < len(toks) && toks[i].op == "" {
					i++
				}
				continue
			case dirChangeVerbs[head]:
				cwd, stack, i = applyDirChange(toks, i, cwd, stack)
				continue
			case searchVerbs[head] || takeVerbs[head] || head == "find":
				end := i + 1
				for end < len(toks) && toks[end].op == "" {
					end++
				}
				if commandCoversProtected(head, shellWords(toks[i+1:end]), cwd, set) {
					return true
				}
				i = end
				continue
			}
		}
		if referencesProtected(toks[i].text, cwd, set) {
			return true
		}
		i++
	}
	return false
}

// applyDirChange 处理从 toks[i]（换目录的命令名）起的一条换目录命令，返回新的工作目录、目录栈与
// 继续处理的位置。选项（-L / -P / --、cmd 的 /d）跳过；落点见 changeDir。
func applyDirChange(toks []shellTok, i int, cwd string, stack []string) (string, []string, int) {
	rest := toks[i+1:]
	for len(rest) > 1 && rest[0].op == "" && isDirFlag(rest[0].text) {
		rest = rest[1:]
	}
	arg, taken := "", 0
	if len(rest) > 0 && rest[0].op == "" && !(len(rest) == 1 && isDirFlag(rest[0].text)) {
		arg, taken = rest[0].text, 1
	}
	next, stack := changeDir(tokenHead(toks[i].text), arg, cwd, stack)
	return next, stack, len(toks) - len(rest) + taken
}

func isDirFlag(tok string) bool {
	return (len(tok) > 1 && tok[0] == '-') || strings.EqualFold(tok, "/d")
}

func isAssignment(tok string) bool {
	name, _, ok := strings.Cut(tok, "=")
	return ok && assignNameRE.MatchString(name)
}

// changeDir 换工作目录。落点定不出来的（cd - 、变量、工作目录还不知道）一律置空：之后的相对路径
// 解析不了，方向是放行。popd 回到目录栈的上一个；pushd 把当前目录压栈。
func changeDir(verb, arg, cwd string, stack []string) (string, []string) {
	switch verb {
	case "popd", "pop-location":
		if len(stack) > 0 {
			cwd, stack = stack[len(stack)-1], stack[:len(stack)-1]
		}
		return cwd, stack
	case "pushd", "push-location":
		next, ok := resolveLikePath(arg, cwd)
		if !ok {
			return "", stack
		}
		return next, append(stack, cwd)
	}
	if arg == "" {
		if home, err := os.UserHomeDir(); err == nil {
			return canonical(home), stack
		}
		return "", stack
	}
	if arg == "-" {
		return "", stack
	}
	next, ok := resolveLikePath(arg, cwd)
	if !ok {
		return "", stack
	}
	return next, stack
}

// referencesProtected 报告一个词里提到的路径是不是这组受保护文件之一。
func referencesProtected(tok, cwd string, set *protectedSet) bool {
	for _, file := range set.files() {
		if tokenReferencesFile(tok, cwd, file, set) {
			return true
		}
	}
	return false
}

// tokenReferencesFile 从文件名出现处往左切到分隔符（多切到等号：f=config.json、--config=…），到文件名为止
// 当路径解析——文件名后面还粘着别的（python 的 '…/config.json'.read()、config.json.bak）不影响，读的都是
// 这一份。`--exclude=config.json` 一类是把它排除出去，不是读它。
func tokenReferencesFile(tok, cwd string, file protectedFile, set *protectedSet) bool {
	loc := file.nameRE.FindStringIndex(tok)
	if loc == nil {
		return false
	}
	left := loc[0]
	for left > 0 && !isCandidateCut(tok[left-1]) {
		left--
	}
	// `${NAME}/…` 是一个变量展开：花括号属于变量名，切候选路径时要把它带上有。
	for left >= 2 && tok[left-1] == '}' {
		open := strings.LastIndexByte(tok[:left-1], '{')
		if open < 1 || tok[open-1] != '$' || strings.IndexAny(tok[open+1:left-1], "${}") >= 0 {
			break
		}
		left = open - 1
		for left > 0 && !isCandidateCut(tok[left-1]) {
			left--
		}
	}
	name := strings.TrimRight(strings.ToLower(tok[:left]), "=")
	if strings.HasPrefix(name, "-") && strings.Contains(name, "exclud") {
		return false
	}
	// python 的字符串前缀与引号里的路径粘成一个词（r'C:\…' → rC:\…）：读的是引号里的路径。
	cand := pyStringPrefixDrive.ReplaceAllString(tok[left:loc[1]], "$1")
	cand = pyStringPrefixMsys.ReplaceAllString(cand, "$1")
	resolved, ok := resolveLikePath(cand, cwd)
	return ok && set.matches(resolved)
}

// pyStringPrefixDrive / pyStringPrefixMsys 是粘在路径前面的 python 字符串前缀（r、b、f、rb 一类），
// 只在后面紧跟盘符或 Git Bash 的 /盘符/ 时才剥——不然 `notes/config.json` 这类相对路径会被误剥。
var (
	pyStringPrefixDrive = regexp.MustCompile(`(?i)^(?:[rbu]{1,2}|f[rbu]{0,2}|[rbu]{0,2}f)([a-z]:[\\/])`)
	pyStringPrefixMsys  = regexp.MustCompile(`(?i)^(?:[rbu]|f[rbu]?|[rbu]?f)(/[a-z]/)`)
)

func isCandidateCut(c byte) bool {
	switch c {
	case '=', '"', '\'', '`', ',', '|', '&', ';', '<', '>', '(', ')', '{', '}', '[', ']':
		return true
	}
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

// commandCoversProtected 判一条「整条命令按参数看范围」的命令，逐个受保护文件问一遍：取物命令看有没有把
// 文件所在的目录取走，find 只在带 -exec 时看检索根，PowerShell 的 Select-String 按自己的参数看，
// 其余（检索命令）看检索根盖不盖住。
func commandCoversProtected(head string, args []string, cwd string, set *protectedSet) bool {
	for _, file := range set.files() {
		switch {
		case takeVerbs[head]:
			if takeCoversFile(head, args, cwd, file, set) {
				return true
			}
		case head == "find":
			if findCoversFile(args, cwd, file) {
				return true
			}
		case head == "select-string" || head == "sls":
			if selectStringCoversFile(args, cwd, file) {
				return true
			}
		default:
			if searchCoversFile(head, args, cwd, file) {
				return true
			}
		}
	}
	return false
}

// windowsTakeVerbs 是 cmd 那几个开关用 / 开头的取物命令；其余取物命令（cp / tar / PowerShell）的开关用 -，
// 以 / 开头的词是 Git Bash 的路径，不能当开关跳过。
var windowsTakeVerbs = map[string]bool{"copy": true, "xcopy": true, "robocopy": true, "move": true}

// takeCoversFile 判一条取物命令（cp / tar / robocopy …）取没取走这个文件：有一个路径参数就是文件本身，
// 或解析出来是文件所在目录或它的祖先，文件就跟着被取走。只取那个目录里的一个别的文件或子目录不算。
func takeCoversFile(head string, args []string, cwd string, file protectedFile, set *protectedSet) bool {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") || (windowsTakeVerbs[head] && strings.HasPrefix(arg, "/")) {
			continue
		}
		if referencesProtected(arg, cwd, set) {
			return true
		}
		if resolved, ok := resolveLikePath(arg, cwd); ok && rootCoversDir(resolved, file.dir, true) {
			return true
		}
	}
	return false
}

// findCoversFile 判一条 find：只列文件名不算读；带 -exec / -execdir / -ok / -okdir 时对找到的文件
// 执行命令，检索根（第一个表达式之前的那些路径，没有就是当前目录）盖住文件所在的目录才算读。
func findCoversFile(args []string, cwd string, file protectedFile) bool {
	exec, rootsDone := false, false
	roots := []string{}
	for _, arg := range args {
		switch {
		case arg == "-exec" || arg == "-execdir" || arg == "-ok" || arg == "-okdir":
			exec = true
		case strings.HasPrefix(arg, "-") || arg == "(" || arg == "!" || arg == `\(` || arg == `\!`:
			rootsDone = true
		case !rootsDone:
			roots = append(roots, arg)
		}
	}
	if !exec {
		return false
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	for _, root := range roots {
		if resolved, ok := resolveLikePath(root, cwd); ok && rootCoversDir(resolved, file.dir, true) {
			return true
		}
	}
	return false
}

// selectStringCoversFile 判 PowerShell 的 Select-String（别名 sls）：检索范围是 -Path / -LiteralPath
// 的值（位置参数在没有 -Pattern 时第一个是检索式，其余按路径看）。-Path E:\ARTEX\* 这种通配符由命令自己
// 在目录里展开，所以带通配符的根拆成「目录 + 文件名模式」看。
func selectStringCoversFile(args []string, cwd string, file protectedFile) bool {
	pattern := false
	covers := func(root string) bool {
		if strings.ContainsAny(root, "*?[") {
			dir, glob := path.Split(strings.ReplaceAll(root, `\`, "/"))
			if !globMatches(glob, file.name) {
				return false
			}
			resolved, ok := resolveLikePath(dir, cwd)
			return ok && resolved == file.dir
		}
		resolved, ok := resolveLikePath(root, cwd)
		return ok && (resolved == file.path || rootCoversDir(resolved, file.dir, true))
	}
	for i := 0; i < len(args); i++ {
		lower := strings.ToLower(args[i])
		switch {
		case lower == "-path" || lower == "-literalpath":
			if i+1 < len(args) {
				i++
				if covers(args[i]) {
					return true
				}
			}
		case strings.HasPrefix(lower, "-path=") || strings.HasPrefix(lower, "-literalpath="):
			if covers(args[i][strings.IndexByte(args[i], '=')+1:]) {
				return true
			}
		case lower == "-pattern":
			pattern = true
			i++
		case strings.HasPrefix(lower, "-"):
		case !pattern:
			pattern = true
		default:
			if covers(args[i]) {
				return true
			}
		}
	}
	return false
}

// searchCoversFile 判一条检索命令：检索根盖住文件所在的目录（递归），或直接点名这个文件，就算读。
// 位置参数里第一个是检索式（检索式经 -e / -f 给了的话就全是检索根）；一个都没有就是当前目录。
// 旗标逐个看：-e / --regexp / -f / --file 只是指定检索式，不收窄范围；--include / -g / --glob 是「只搜这些」，
// 模式点到这个文件才算读得到；--exclude / --exclude-dir 把它或它所在的目录排掉、--type-not / -T 排掉它的
// 类型、按别的类型或文件清单收窄的，说不清就不判；--directories=recurse 是放宽递归。
func searchCoversFile(head string, args []string, cwd string, file protectedFile) bool {
	recursive := defaultRecursiveSearch[head]
	patternFlag := false
	includes := []string{}
	roots := []string{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		lower := strings.ToLower(arg)
		if !isSearchFlag(head, arg) {
			roots = append(roots, arg)
			continue
		}
		name, value, hasValue := strings.Cut(lower, "=")
		next := func() string { // 旗标的值：等号后的，或下一个参数
			if hasValue {
				return value
			}
			if i+1 < len(args) {
				i++
				return strings.ToLower(args[i])
			}
			return ""
		}
		switch {
		case lower == "/s":
			recursive = true
		case lower == "--no-recursive" || lower == "--no-recurse":
			recursive = false
		case name == "-e" || name == "--regexp" || name == "-f" || name == "--file":
			patternFlag = true
			next()
		case name == "--include" || name == "-g" || name == "--glob" || name == "--iglob":
			if g := next(); g != "" {
				includes = append(includes, g)
			}
		case name == "--exclude":
			if globMatches(next(), file.name) {
				return false
			}
		case name == "--exclude-dir":
			if globMatches(next(), path.Base(file.dir)) {
				return false
			}
		case name == "--type-not":
			if searchTypeCovers(next(), file.name) {
				return false
			}
		case name == "-t" || name == "--type":
			if !searchTypeCovers(next(), file.name) {
				return false
			}
		case name == "--directories" || name == "--directory":
			switch next() {
			case "recurse":
				recursive = true
			case "skip", "no", "none":
				recursive = false
			}
		case searchFlagNarrows(head, lower):
			return false
		case !defaultRecursiveSearch[head] && shortFlagRecurses(lower):
			recursive = true
		}
	}
	if len(includes) > 0 && !globsMatch(includes, file.name) {
		return false
	}
	if !patternFlag && len(roots) > 0 {
		roots = roots[1:]
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	for _, root := range roots {
		if searchRootCovers(root, cwd, file, recursive) {
			return true
		}
	}
	return false
}

func isSearchFlag(head, arg string) bool {
	return (strings.HasPrefix(arg, "-") && len(arg) > 1) || (head == "findstr" && strings.HasPrefix(arg, "/"))
}

func globsMatch(globs []string, name string) bool {
	for _, g := range globs {
		if globMatches(g, name) {
			return true
		}
	}
	return false
}

// searchTypeCovers 报告 ripgrep 的一个类型过滤（-t / --type / --type-not）留不留得下这个文件：
// json 类型含 *.json，toml 含 *.toml，别的类型不含受保护的配置文件。
func searchTypeCovers(typ, name string) bool {
	lower := strings.ToLower(name)
	if typ == "json" {
		return strings.HasSuffix(lower, ".json")
	}
	return typ == "toml" && strings.HasSuffix(lower, ".toml")
}

// searchFlagNarrows 报告这个旗标把检索范围收窄到了说不清的地方。检索式旗标（-e / -f / --regexp / --file）与
// include / exclude / 类型在 searchCoversFile 里单独判，不在这里。
func searchFlagNarrows(head, flag string) bool {
	switch head {
	case "grep", "egrep", "fgrep":
		return hasAnyPrefix(flag, "--exclude-from", "--include-dir")
	case "findstr":
		return hasAnyPrefix(flag, "/g", "/f", "/d")
	}
	return hasAnyPrefix(flag, "-G", "--ignore-file", "--max-depth", "--depth")
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// shortFlagRecurses 报告 grep 族的一个合写短旗标里有没有递归（-r / -R）。
func shortFlagRecurses(flag string) bool {
	return shortFlagRE.MatchString(flag) && strings.ContainsAny(flag, "rR")
}

// searchRootCovers 判一个检索根。通配符分两种：不带分隔符的由 shell 在当前目录展开，匹配得到文件名、
// 又正好在文件所在的目录里，等于点名读它；带分隔符的（grep password /e/ARTEX/*.json）只看最后一段，它匹配得到
// 文件名、前面的目录又是对的才算。其余按路径解析——点名文件本身，或递归时根是文件所在目录或它的祖先。
func searchRootCovers(root, cwd string, file protectedFile, recursive bool) bool {
	if strings.ContainsAny(root, "*?[") {
		if !strings.ContainsAny(root, `/\`) {
			return globMatches(root, file.name) && cwd == file.dir
		}
		dir, glob := path.Split(strings.ReplaceAll(root, `\`, "/"))
		if !globMatches(glob, file.name) {
			return false
		}
		resolved, ok := resolveLikePath(dir, cwd)
		return ok && resolved == file.dir
	}
	resolved, ok := resolveLikePath(root, cwd)
	if !ok {
		return false
	}
	return resolved == file.path || rootCoversDir(resolved, file.dir, recursive)
}

func globMatches(glob, name string) bool {
	ok, err := path.Match(strings.ToLower(strings.TrimSpace(glob)), name)
	return err == nil && ok
}

// rootCoversDir 报告以 root 为检索根读不读得到 dir 里的文件：根就是 dir，或递归且根是它的祖先。
// 根目录（Linux 的 "/"）是任何目录的祖先——拼上分隔符再比前缀的话它会变成 "//"，比不上；Windows 的盘符根
// canonical 之后是 "e:"。
func rootCoversDir(root, dir string, recursive bool) bool {
	if root == dir {
		return recursive
	}
	if !recursive {
		return false
	}
	if root == "/" || root == "" {
		return true
	}
	return strings.HasPrefix(dir, strings.TrimSuffix(root, "/")+"/")
}

// grepToolCovers 判 SDK 的 Grep 工具（默认递归）：path 是受保护文件本身；或检索根是文件所在目录或
// 它的祖先，且 glob / type 没有把这个文件排除在外（为空，或匹配得到它）。path 为空是工作目录。
// 检索式不用看：读的是文件的全部内容，检索式是什么都读得到。
func grepToolCovers(subject []byte, workingDir string, set *protectedSet) bool {
	var in struct {
		Path string `json:"path"`
		Glob string `json:"glob"`
		Type string `json:"type"`
	}
	if err := json.Unmarshal(subject, &in); err != nil {
		return false
	}
	in.Glob = strings.TrimSpace(in.Glob)
	in.Type = strings.TrimSpace(in.Type)
	cwd := canonical(workingDir)
	root := in.Path
	if strings.TrimSpace(root) == "" {
		root = cwd
	}
	resolved, ok := resolveLikePath(root, cwd)
	if !ok {
		return false
	}
	for _, file := range set.files() {
		if in.Glob != "" && !globMentionsFile(in.Glob, file) {
			continue
		}
		if in.Type != "" && !searchTypeCovers(strings.ToLower(in.Type), file.name) {
			continue
		}
		if resolved == file.path || rootCoversDir(resolved, file.dir, true) {
			return true
		}
	}
	return false
}

// globMentionsFile 报告一个 glob 过滤（**/*.{ts,tsx}、*.json、config.json）留不留得下这个文件：
// 花括号展开成几个候选，哪个匹配得到文件名或它的完整路径都算。path.Match 认不了 **，先剥掉。
func globMentionsFile(glob string, file protectedFile) bool {
	for _, g := range expandBraces(glob) {
		g = strings.ToLower(strings.TrimSpace(g))
		g = strings.TrimPrefix(g, "./")
		if globMatches(g, file.name) || globMatches(g, file.path) || globMatches(strings.TrimPrefix(g, "**/"), file.name) {
			return true
		}
	}
	return false
}

// expandBraces 把 glob 里第一组 {a,b} 展开成几个候选；没有花括号或没闭合的原样返回。
func expandBraces(glob string) []string {
	open := strings.IndexByte(glob, '{')
	if open < 0 {
		return []string{glob}
	}
	close := strings.IndexByte(glob[open:], '}')
	if close <= 0 {
		return []string{glob}
	}
	close += open
	out := []string{}
	for _, alt := range strings.Split(glob[open+1:close], ",") {
		out = append(out, glob[:open]+alt+glob[close+1:])
	}
	return out
}

// shellTok 是摊出来的一个词。op 非空时是命令分隔符（; | &）；quoted 表示整个词就是一段引号里的内容
// （解释器的 -c 参数要看这个）。
type shellTok struct {
	text   string
	op     string
	quoted bool
}

// lexShell 按 bash 的词法把进 shell 的文本摊成词：引号在词法阶段消掉、紧挨着的引号段拼成一个词；
// 引号之外，空白与 shell 的元字符（<>(){}[]、反引号、逗号）是分隔符，命令分隔符（; 换行 | || & &&）
// 单独成一个词。引号里的分隔符不是分隔符（"a|b" 是一个检索式，不是两条命令）。等号留在词里，
// 取候选时再按等号切。没闭合的引号把后面的文本并进当前词——判不出来，方向是放行。
func lexShell(text string) []shellTok {
	var toks []shellTok
	var cur strings.Builder
	var quote byte
	started, quoteEnd := -1, -1 // 当前词的起点、它开头那段引号的结束位置（紧挨着的下标）；-1 = 不是以引号起头
	flush := func(pos int) {
		if started < 0 {
			return
		}
		toks = append(toks, shellTok{text: cur.String(), quoted: quoteEnd == pos})
		cur.Reset()
		started = -1
	}
	operator := func(op string, pos int) {
		flush(pos)
		toks = append(toks, shellTok{op: op})
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if quote != 0 {
			// 双引号里反斜杠只转义 $ ` " \ 与换行，其余原样（Windows 路径的 \U、\x 都在这里）。
			if c == '\\' && quote == '"' && i+1 < len(text) && strings.IndexByte("$`\"\\\n", text[i+1]) >= 0 {
				i++
				if text[i] != '\n' {
					cur.WriteByte(text[i])
				}
				continue
			}
			if c == quote {
				quote = 0
				if quoteEnd < 0 && started >= 0 {
					quoteEnd = i + 1 // 词以这段引号起头：记下它紧挨着的结束位置
				}
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch {
		case c == '\'' || c == '"':
			if started < 0 {
				started = i
			}
			quote = c
		case c == ';' || c == '\n':
			operator(";", i)
		case c == '|' || c == '&':
			if i+1 < len(text) && text[i+1] == c {
				i++
			}
			operator(string(c), i)
		case c == '$' && i+1 < len(text) && text[i+1] == '{' && strings.IndexByte(text[i+2:], '}') >= 0:
			// `${NAME}` 是一个变量展开：花括号是它的一部分，不是分隔符（${HOME}/.claude.json 是一个路径词）。
			if started < 0 {
				started = i
			}
			end := i + 2 + strings.IndexByte(text[i+2:], '}') + 1
			cur.WriteString(text[i:end])
			i = end - 1
		case isShellSep(rune(c)):
			flush(i)
		default:
			if started < 0 {
				started = i
			}
			cur.WriteByte(c)
		}
	}
	flush(len(text))
	return toks
}

func isShellSep(r rune) bool {
	switch r {
	case '<', '>', '(', ')', '{', '}', '[', ']', '`', ',':
		return true
	}
	return r == ' ' || r == '\t' || r == '\r'
}

// spliceInnerScripts 把 `bash -c "<脚本>"`（cmd 的 /c、PowerShell 的 -Command，python / node 的 -e 同理）
// 里引号中的程序文本再摊成词、原地替换，前后各隔一个分隔符：那是一段独立的程序，不摊开的话
// `bash -c "cd /e/ARTEX && cat config.json"`、`python -c "os.chdir('/e/ARTEX'); open('config.json')"`
// 整段是一个词，里面的 cd 与相对路径都看不见。python 的程序文本按 shell 词法摊只是近似，够用：
// 要找的是 os.chdir 与文件名。
func spliceInnerScripts(toks []shellTok, depth int) []shellTok {
	out := make([]shellTok, 0, len(toks)+4)
	for i := 0; i < len(toks); i++ {
		out = append(out, toks[i])
		if depth >= innerScriptDepth || toks[i].op != "" || i+1 >= len(toks) || !toks[i+1].quoted {
			continue
		}
		head := interpreterBefore(toks, i)
		if !scriptFlag[strings.ToLower(toks[i].text)] || !(scriptInterpreters[head] || strings.HasPrefix(head, "python")) {
			continue
		}
		out = append(out, shellTok{op: ";"})
		out = append(out, spliceInnerScripts(lexShell(toks[i+1].text), depth+1)...)
		out = append(out, shellTok{op: ";"})
		i++ // 程序文本那个词已替换
	}
	return out
}

// interpreterBefore 从 i 往找回这条命令的解释器名（跳过它后面的选项）；找不到返回空串。
func interpreterBefore(toks []shellTok, i int) string {
	for i--; i >= 0 && toks[i].op == ""; i-- {
		if !strings.HasPrefix(toks[i].text, "-") {
			return tokenHead(toks[i].text)
		}
	}
	return ""
}

// skipNoiseAt 从 i 起剥掉命令头前面不算命令名的词，返回新的位置。
func skipNoiseAt(toks []shellTok, i int) int {
	for i < len(toks) && toks[i].op == "" {
		head := tokenHead(toks[i].text)
		switch {
		case noiseVerbs[head]:
			i++
		case head == "sudo" || head == "doas":
			i++
			for i < len(toks) && toks[i].op == "" && strings.HasPrefix(toks[i].text, "-") {
				i++
			}
		case head == "env":
			i++
			for i < len(toks) && toks[i].op == "" &&
				(strings.HasPrefix(toks[i].text, "-") || strings.Contains(toks[i].text, "=")) {
				i++
			}
		default:
			return i
		}
	}
	return i
}

func shellWords(toks []shellTok) []string {
	out := make([]string, 0, len(toks))
	for _, tok := range toks {
		out = append(out, tok.text)
	}
	return out
}

// tokenHead 是一个词的「命令名」形态：小写、只留最后一段路径、去 .exe。
func tokenHead(tok string) string {
	if i := strings.LastIndexAny(tok, `/\`); i >= 0 {
		tok = tok[i+1:]
	}
	return strings.TrimSuffix(strings.ToLower(tok), ".exe")
}

// resolveLikePath 把命令里的一个路径词解析成比较用的规范形态（见 canonical）。Windows 的几种等价写法
// 先归一：Git Bash 的 /e/… 与 WSL 的 /mnt/e/…、长路径前缀 \\?\、管理共享 \\host\E$\…、盘符后不带分隔符
// 的 E:ARTEX。相对路径按 cwd 解析，cwd 为空（工作目录不知道）时解析不了。URL 与带着未知变量的写法也
// 解析不了；家目录的 ~、$HOME、${HOME}、$env:USERPROFILE、%USERPROFILE% 展开成当前用户的家目录。
func resolveLikePath(cand, cwd string) (string, bool) {
	cand = strings.ReplaceAll(cand, `\`, "/")
	lower := strings.ToLower(cand)
	switch {
	case strings.HasPrefix(lower, "file:///"):
		cand = cand[len("file:///"):]
	case strings.HasPrefix(lower, "//?/unc/"):
		cand = "//" + cand[len("//?/unc/"):]
	case strings.HasPrefix(lower, "//?/"), strings.HasPrefix(lower, "//./"):
		cand = cand[4:]
	}
	if runtime.GOOS == "windows" {
		lower = strings.ToLower(cand)
		if strings.HasPrefix(lower, "unc/") {
			cand = "//" + cand[4:]
		}
		switch {
		case uncAdminShareRE.MatchString(cand):
			m := uncAdminShareRE.FindStringSubmatch(cand)
			cand = strings.ToLower(m[1]) + ":" + m[2]
		case msysDriveRE.MatchString(cand):
			m := msysDriveRE.FindStringSubmatch(cand)
			cand = strings.ToLower(m[1]) + ":" + m[2]
		case driveRelativeRE.MatchString(cand):
			cand = cand[:2] + "/" + cand[2:]
		}
	}
	cand = multiSlashRE.ReplaceAllString(cand, "/")
	if cand == "" || strings.Contains(cand, "://") {
		return "", false
	}
	if cand == "~" || strings.HasPrefix(cand, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", false
		}
		cand = strings.ReplaceAll(home, `\`, "/") + strings.TrimPrefix(cand, "~")
	}
	if homeVarRE.MatchString(cand) {
		if home, err := os.UserHomeDir(); err == nil {
			cand = homeVarRE.ReplaceAllLiteralString(cand, strings.ReplaceAll(home, `\`, "/"))
		}
	}
	if strings.HasPrefix(strings.ToLower(cand), "%cd%") {
		cand = cwd + cand[len("%cd%"):]
	}
	for _, pwd := range []string{"${PWD}", "${pwd}", "$PWD", "$pwd"} {
		cand = strings.ReplaceAll(cand, pwd, cwd)
	}
	if strings.ContainsAny(cand, "$%") {
		return "", false // 还有别的变量：拼不出来
	}
	switch {
	case windowsDriveRE.MatchString(cand):
		return canonical(cand), true
	case strings.HasPrefix(cand, "/"):
		if len(cwd) > 1 && cwd[1] == ':' {
			return canonical(cwd[:2] + cand), true // 没有盘符的绝对路径：按当前盘
		}
		return canonical(cand), true
	case cwd == "":
		return "", false
	}
	return canonical(cwd + "/" + cand), true
}

// canonical 是比较用的规范形态：改正斜杠、并掉重复的分隔符，Windows 上再不分大小写并去掉每一段末尾的
// 点与空格（Windows 都忽略），Clean；最后顺着符号链接 / 目录联接走到真实落点，走不到就按字面。空串原样。
func canonical(p string) string {
	if p == "" {
		return ""
	}
	p = lexicalPath(p)
	if real, err := filepath.EvalSymlinks(filepath.FromSlash(p)); err == nil {
		p = lexicalPath(real)
	}
	return p
}

func lexicalPath(p string) string {
	p = multiSlashRE.ReplaceAllString(strings.ReplaceAll(p, `\`, "/"), "/")
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
		if len(p) > 2 && p[1] == ':' { // 盘符那一段不剪
			p = p[:2] + trimSegmentEnds(p[2:])
		} else {
			p = trimSegmentEnds(p)
		}
	}
	return path.Clean(p)
}

func trimSegmentEnds(p string) string {
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if seg != ".." { // `..` 整段都是点，不是「末尾的点」
			segs[i] = strings.TrimRight(seg, ". ")
		}
	}
	return strings.Join(segs, "/")
}

// isPlatformConfigFile 报告解析出来的这个路径是不是平台自己的配置文件：config.Path() 那一份（含
// config.json.bak 这类副本）；或靶场实例的那一份——运维脚本（scripts/artex-lab.py）把它放在平台目录同级的
// artex-lab 下，只认这一处，别处的同名文件（目标站点素材里常见）不拦。
func isPlatformConfigFile(resolved string) bool {
	platform := canonical(config.Path())
	if resolved == platform || strings.HasPrefix(resolved, platform+".") {
		return true
	}
	return resolved == path.Join(path.Dir(path.Dir(platform)), "artex-lab", "config-lab.json")
}
