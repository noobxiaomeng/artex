package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/httpidentity"
	"github.com/Autumn-27/artex/internal/sandbox"
	"github.com/Autumn-27/artex/internal/toolguard"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// 本文件实现自定义工具执行器(docs/自定义工具设计.md)。system=false 的 tools 行按
// kind 分派:command(渲染命令→复用 Bash 底层 run)、script(仅 Python;写临时文件、
// stdin=参数 JSON + env TOOL_*、用配置的解释器)、http(原生请求+可设代理)。这些工具
// 像流量/编排工具一样 seed 不需要(它们本就在 tools 表),经 hostTools 注入、按绑定过滤。

// ---------- 自定义工具 CRUD ----------

type customToolReq struct {
	Key         string          `json:"key"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Enabled     bool            `json:"enabled"`
	Kind        string          `json:"kind"` // command | script | http
	Exec        json.RawMessage `json:"exec"`
	Deferred    bool            `json:"deferred"`
}

var reToolKey = reAgentKey // 同 agent key 规则:小写字母开头 + 小写字母/数字/下划线

// validateHTTPToolProxy rejects an http tool whose exec.proxy cannot be used as a
// proxy URL. Saving one would let the runtime fall back to a direct connection
// while the operator believes it is proxied (audit go-server-2-k7), so the bad
// value is refused at save time.
//
// 判据与运行时（httpProxyTransport 的 url.Parse + http.ProxyURL）一致，而不是
// traffic.ValidateProxyURL：后者不收 socks5h，而 http 工具的传输层是支持的
// （repeater_test.go 的 TestRepeaterProxyTransportConstruction 钉着 socks5h）。
// 保存期校验比运行时更严会把一个本来能用的配置挡在门外。
func validateHTTPToolProxy(kind string, execRaw json.RawMessage) error {
	if kind != "http" || len(execRaw) == 0 {
		return nil
	}
	var spec struct {
		Proxy string `json:"proxy"`
	}
	if err := json.Unmarshal(execRaw, &spec); err != nil {
		return fmt.Errorf("exec 规格格式无效: %w", err)
	}
	proxyStr := strings.TrimSpace(spec.Proxy)
	if proxyStr == "" {
		return nil
	}
	u, err := url.Parse(proxyStr)
	if err != nil {
		// 不把 url.Parse 的原始错误回给调用方：它的报错串里带完整代理地址，口令
		// 里有空格时连打码都做不到（审计 go-server-11-k2 复审）。
		return fmt.Errorf("代理配置无效: 代理地址格式无效（须为 http://、https:// 或 socks5:// 开头，地址里不能有空格）")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	case "":
		return fmt.Errorf("代理配置无效: 缺少协议（用 http://、https:// 或 socks5://）")
	default:
		return fmt.Errorf("代理配置无效: 不支持的代理协议 %q（用 http、https、socks5 或 socks5h）", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("代理配置无效: 缺少主机地址")
	}
	return nil
}

func (s *Server) pgCreateCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req customToolReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.Key = strings.TrimSpace(req.Key)
	if !reToolKey.MatchString(req.Key) {
		writeErr(w, 400, "key 需小写字母开头，仅含小写字母/数字/下划线")
		return
	}
	if req.Kind != "command" && req.Kind != "script" && req.Kind != "http" && req.Kind != "shell" {
		writeErr(w, 400, "kind 需为 command / script / http / shell")
		return
	}
	if req.Kind == "http" && !hasSchemaProps(req.Schema) {
		writeErr(w, 400, "http 工具必须提供参数 JSON Schema(不能留空)")
		return
	}
	if err := validateHTTPToolProxy(req.Kind, req.Exec); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if exist, _ := pg.GetTool(req.Key); exist != nil {
		writeErr(w, 409, "该 key 已存在(内置或自定义工具)")
		return
	}
	if err := pg.CreateCustomTool(&db.Tool{
		Key: req.Key, Description: req.Description, Schema: req.Schema, Agents: req.Agents,
		Enabled: req.Enabled, Kind: req.Kind, Exec: req.Exec, Deferred: req.Deferred,
	}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"key": req.Key})
}

func (s *Server) pgUpdateCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	existing, err := pg.GetTool(key)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if existing == nil || existing.System {
		writeErr(w, 400, "只能编辑自定义工具")
		return
	}
	var req customToolReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Kind != "command" && req.Kind != "script" && req.Kind != "http" && req.Kind != "shell" {
		writeErr(w, 400, "kind 需为 command / script / http / shell")
		return
	}
	if req.Kind == "http" && !hasSchemaProps(req.Schema) {
		writeErr(w, 400, "http 工具必须提供参数 JSON Schema(不能留空)")
		return
	}
	if err := validateHTTPToolProxy(req.Kind, req.Exec); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := pg.UpdateCustomTool(&db.Tool{
		Key: key, Description: req.Description, Schema: req.Schema, Agents: req.Agents,
		Enabled: req.Enabled, Kind: req.Kind, Exec: req.Exec, Deferred: req.Deferred,
	}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) pgDeleteCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	if err := pg.DeleteCustomTool(key); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": key})
}

// testToolReq is a dry-run request from the editor: run the given (possibly unsaved)
// exec spec with sample params, without persisting the tool. Same executor path as a
// real tool call — it runs arbitrary command/script/http on the server, which the
// custom-tool feature already allows, so no new capability is granted.
type testToolReq struct {
	Kind   string          `json:"kind"` // command | script | http
	Exec   json.RawMessage `json:"exec"`
	Params map[string]any  `json:"params"`
}

// pgTestCustomTool executes an exec spec once and returns its raw output + error
// flag, so the editor can debug a tool before saving it. Per-kind timeouts still
// apply from the exec spec (with defaults); the outer ceiling is a hard backstop.
func (s *Server) pgTestCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req testToolReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}
	params := req.Params
	if params == nil {
		params = map[string]any{}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	tc := &actool.ToolContext{WorkingDir: s.m.dir, BaseEnv: agent.ShellChildEnv(nil, nil)} // run in the project dir, like a real call
	if mgr := sandbox.Default(); mgr != nil && mgr.Enabled() && (req.Kind == "command" || req.Kind == "script") {
		ephemeralTarget := sandbox.Target{Scope: sandbox.ScopeEphemeral, OwnerID: fmt.Sprintf("dryrun-%d", time.Now().UnixNano())}
		ctx = sandbox.WithTarget(ctx, ephemeralTarget)
		tc.WorkingDir = mgr.Config().LocalRootFor(ephemeralTarget)
		tc.Env = mgr.ProxyEnv(s.m.traffic != nil)
		defer func() {
			rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer rcancel()
			_ = mgr.Remove(rctx, ephemeralTarget)
			_ = os.RemoveAll(mgr.Config().LocalRootFor(ephemeralTarget))
		}()
	}
	var res actool.Result
	switch req.Kind {
	case "command":
		res, _ = s.runCommandTool(ctx, req.Exec, params, tc)
	case "script":
		res, _ = s.runScriptTool(ctx, "test", req.Exec, params, tc)
	case "http":
		res, _ = s.runHTTPTool(ctx, req.Exec, params, tc)
	case "shell":
		writeErr(w, 400, "shell 类型工具是 bash 环境声明，无可执行内容")
		return
	default:
		writeErr(w, 400, "未知工具类型: "+req.Kind)
		return
	}
	writeJSON(w, 200, map[string]any{"output": res.Flatten(), "is_error": res.IsError})
}

// ---------- Python 解释器(检测 + 入库 + 覆盖) ----------

const settingPythonInterp = "python_interpreter"

// detectPython finds a python interpreter absolute path (python3 preferred).
func detectPython() string {
	for _, c := range []string{"python3", "python"} {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}

// pythonInterpreter resolves the interpreter in this order:
//  1. user/stored value, but ONLY if it still exists on disk
//  2. live detection (python3 → python from PATH)
//
// 存在的意义：settings 里的值是开机时自动检测后写进去的绝对路径，换机器 / 换盘 /
// 重装 python 之后那条路径会失效。此前它被无条件返回，导致自定义脚本工具直接用
// 一个不存在的解释器启动、报错还不容易定位。现在失效即回落到实时检测。
func (s *Server) pythonInterpreter() string {
	if v, ok, _ := s.m.pg.GetSetting(settingPythonInterp); ok {
		if p := strings.TrimSpace(v); p != "" {
			if _, err := os.Stat(p); err == nil {
				return p
			}
			log.Printf("[custom-tool] 存储的 python 解释器已失效(%s)，回落到自动检测", p)
		}
	}
	return detectPython()
}

// seedPythonInterpreter stores the auto-detected interpreter on startup if unset
// (never clobbers a user-set value).
func (s *Server) seedPythonInterpreter() {
	if v, ok, _ := s.m.pg.GetSetting(settingPythonInterp); ok && strings.TrimSpace(v) != "" {
		return
	}
	if p := detectPython(); p != "" {
		_ = s.m.pg.SetSetting(settingPythonInterp, p)
		log.Printf("[custom-tool] 自动检测到 python 解释器: %s", p)
	}
}

// ---------- exec 规格 ----------

type commandExec struct {
	Command   string `json:"command"`
	TimeoutMs int    `json:"timeout_ms"`
}
type scriptExec struct {
	Code      string `json:"code"`
	TimeoutMs int    `json:"timeout_ms"`
}
type httpExec struct {
	Method            string            `json:"method"`
	URL               string            `json:"url"`
	Headers           map[string]string `json:"headers"`
	Body              string            `json:"body"`
	TimeoutMs         int               `json:"timeout_ms"`
	Proxy             string            `json:"proxy"`
	UseRecordingProxy bool              `json:"use_recording_proxy"`
}

func timeoutOr(ms, def int) time.Duration {
	if ms <= 0 {
		return time.Duration(def) * time.Millisecond
	}
	return time.Duration(ms) * time.Millisecond
}

// ---------- 通用工具构造 ----------

// customTools builds CoreTools for every user-defined (system=false) tool row.
// shell-kind tools are environment hints only — they surface in the Bash tool
// description via ToolResolve and do NOT create callable tool entries here.
func (s *Server) customTools() ([]actool.CoreTool, error) {
	rows, err := s.m.pg.ListCustomTools()
	if err != nil {
		return nil, err
	}
	out := make([]actool.CoreTool, 0, len(rows))
	for _, t := range rows {
		if t.Kind == "shell" {
			continue // shell hints are handled by ToolResolve → Bash description
		}
		out = append(out, s.buildCustomTool(t))
	}
	return out, nil
}

// buildCustomTool turns one custom-tool row into a CoreTool. Empty schema → a thin
// {args:string} (薄壳工具), so command/http templates can use {args}.
func (s *Server) buildCustomTool(t *db.Tool) actool.CoreTool {
	schema := ensureSchema(t.Schema)
	key, kind, execRaw := t.Key, t.Kind, t.Exec
	run := func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		var params map[string]any
		if len(in) > 0 {
			_ = json.Unmarshal(in, &params)
		}
		if params == nil {
			params = map[string]any{}
		}
		switch kind {
		case "command":
			return s.runCommandTool(ctx, execRaw, params, tc)
		case "script":
			return s.runScriptTool(ctx, key, execRaw, params, tc)
		case "http":
			return s.runHTTPTool(ctx, execRaw, params, tc)
		default:
			return actool.Errorf("未知自定义工具类型: " + kind), nil
		}
	}
	return actool.Build(actool.Spec{
		Name: key, Description: t.Description, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}

// hasSchemaProps reports whether raw is a JSON-Schema object with ≥1 property.
// http tools require an explicit schema (the auto {args} shell can't name the
// {param} placeholders in URL/headers/body), so an empty schema is rejected.
func hasSchemaProps(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	props, _ := m["properties"].(map[string]any)
	return len(props) > 0
}

// ensureSchema returns the tool's schema, or a thin {args:string} when none given.
func ensureSchema(raw json.RawMessage) map[string]any {
	var m map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	props, _ := m["properties"].(map[string]any)
	if len(props) > 0 {
		return m
	}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"args": map[string]any{"type": "string", "description": "命令/参数(自由文本)"},
		},
	}
}

// ---------- command:渲染命令 → 复用 Bash 底层 run ----------

func (s *Server) runCommandTool(ctx context.Context, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	if tc == nil {
		tc = &actool.ToolContext{}
	}
	if tc.BaseEnv == nil {
		// 所有调用方都必须从白名单环境起子进程，含以后新增的直接调用。
		tc.BaseEnv = agent.ShellChildEnv(nil, nil)
	}
	var spec commandExec
	_ = json.Unmarshal(execRaw, &spec)
	if strings.TrimSpace(spec.Command) == "" {
		return actool.Errorf("command 为空"), nil
	}
	cmd := renderTemplate(spec.Command, params, shellQuote)
	// 复用受资源上限保护的 Bash 底层 run：自动继承安全 floor / 内存与超时限制 /
	// 代理 env / 输出溢出。spec.TimeoutMs 必须透传，避免被 Bash 默认 120s 静默截断。
	bashIn, _ := json.Marshal(bashToolInput(cmd, spec.TimeoutMs))
	return commandToolBash(ctx, bashIn, tc)
}

// commandToolBash 是命令型自定义工具真正执行命令的入口（默认就是 Bash 工具）。
var commandToolBash = func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	return toolguard.NewBash().Call(ctx, in, tc)
}

func bashToolInput(cmd string, timeoutMs int) map[string]any {
	payload := map[string]any{"command": cmd}
	if timeoutMs > 0 {
		payload["timeout_ms"] = timeoutMs
	}
	return payload
}

// ---------- script(仅 Python):临时文件 + stdin JSON + env ----------

func (s *Server) runScriptTool(ctx context.Context, key string, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec scriptExec
	_ = json.Unmarshal(execRaw, &spec)
	if strings.TrimSpace(spec.Code) == "" {
		return actool.Errorf("script code 为空"), nil
	}
	workDir := s.m.dir
	var base, sessionEnv []string
	if tc != nil {
		if tc.WorkingDir != "" {
			workDir = tc.WorkingDir
		}
		sessionEnv = tc.Env
		base = tc.BaseEnv
	}
	// 环境与 Bash 工具同一口径：白名单基底 + 会话要叠的变量，不继承平台进程全量环境。
	env := agent.ShellChildEnv(base, sessionEnv)
	timeout := toolguard.FromEnv().ResolveTimeout(spec.TimeoutMs)
	var (
		body string
		err  error
	)
	if mgr := sandbox.Default(); mgr != nil && mgr.Enabled() {
		body, err = execPythonSandbox(ctx, mgr, key, spec.Code, params, workDir, env, timeout)
	} else {
		interp := s.pythonInterpreter()
		if interp == "" {
			return actool.Errorf("未配置且未检测到 python 解释器(在系统配置里设置)"), nil
		}
		body, err = execPython(ctx, interp, key, spec.Code, params, workDir, env, timeout)
	}
	if err != nil {
		out := actool.Capture(tc, body)
		if out != "" {
			out += "\n\n"
		}
		return actool.Errorf(out + maskSecrets(err.Error())), nil
	}
	return actool.Text(actool.Capture(tc, body)), nil
}

// execPython writes the code to a temp .py under workDir/.tools, runs it via interp
// with the params JSON on stdin + scalar params mirrored to TOOL_<NAME> env, and
// returns combined stdout+stderr (with a timeout/exit note). env 是子进程整份环境。
// 执行者沙箱（Linux）：argv 交给 wrapExecArgv，保持与 SDK Bash 同一收口。
var wrapExecArgv = agent.WrapExecArgv

// toolguardConfig translates the host's live SDK limits into the upstream
// subprocess runner. The foreground deadline remains owned by runCtx; a
// background lifetime must not be applied to this one-shot script.
func toolguardConfig() toolguard.Config {
	limits := agent.ResourceLimits()
	return toolguard.Config{
		MemoryLimitMB:  int(limits.MemoryLimitBytes >> 20),
		Timeout:        limits.ForegroundTimeout,
		PollInterval:   limits.PollInterval,
		Grace:          limits.Grace,
		MaxOutputBytes: toolguard.DefaultMaxOutputBytes,
	}
}

func execPython(ctx context.Context, interp, key, code string, params map[string]any, workDir string, env []string, timeout time.Duration) (string, error) {
	toolsDir := filepath.Join(workDir, ".tools")
	if err := os.MkdirAll(toolsDir, 0o755); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(toolsDir, key+"-*.py")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.WriteString(code); err != nil {
		f.Close()
		return "", err
	}
	f.Close()

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	argv := wrapExecArgv(workDir, []string{interp, tmp})
	c := exec.Command(argv[0], argv[1:]...)
	c.Dir = workDir
	actool.SetDetached(c)
	if env == nil {
		// 没给环境就用执行者 shell 的白名单：exec.Cmd 的 nil 环境是「全量继承」，不能让调用方漏传就漏出去。
		env = agent.ShellChildEnv(nil, nil)
	}
	c.Env = env
	for k, v := range params { // 标量参数镜像成 TOOL_<NAME>
		if sv, ok := scalarStr(v); ok {
			c.Env = append(c.Env, "TOOL_"+strings.ToUpper(k)+"="+sv)
		}
	}
	pj, _ := json.Marshal(params)
	c.Stdin = bytes.NewReader(pj) // 参数 JSON 走 stdin
	res := toolguard.Run(runCtx, toolguardConfig(), c)
	body := res.Output
	if res.OutputTruncated {
		body += "\n\n[output truncated at capture limit]"
	}
	if res.MemoryKilled {
		return body, errors.New(toolguard.FormatMemoryKilled(res.PeakMemoryBytes, res.MemoryLimitBytes, res.KilledByCgroup))
	}
	if res.TimedOut {
		return body, fmt.Errorf("[command timed out (configured limit %s)]", timeout)
	}
	if res.Err != nil {
		return body, fmt.Errorf("[exit: %w]", res.Err)
	}
	return body, nil
}

// execPythonSandbox runs a script in the target's own workspace and bounded
// execution environment; the caller supplies the whitelisted environment.
func execPythonSandbox(ctx context.Context, mgr *sandbox.Manager, key, code string, params map[string]any, workDir string, env []string, timeout time.Duration) (string, error) {
	target, ok := sandbox.TargetFrom(ctx)
	if !ok {
		target = sandbox.Target{Scope: sandbox.ScopeEphemeral, OwnerID: fmt.Sprintf("script-%d", time.Now().UnixNano())}
		defer func() {
			rctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = mgr.Remove(rctx, target)
			_ = os.RemoveAll(mgr.Config().LocalRootFor(target))
		}()
	}
	hostRoot := mgr.Config().LocalRootFor(target)
	if _, within := sandbox.CheckPathWithinRoot(hostRoot, workDir); !within {
		workDir = hostRoot
	}
	toolsDir := filepath.Join(workDir, ".tools")
	if err := os.MkdirAll(toolsDir, 0o777); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(toolsDir, key+"-*.py")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.WriteString(code); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	_ = os.Chmod(tmp, 0o644)
	env = append([]string{}, env...)
	for k, v := range params {
		if sv, ok := scalarStr(v); ok {
			env = append(env, "TOOL_"+strings.ToUpper(k)+"="+sv)
		}
	}
	pj, _ := json.Marshal(params)
	res := mgr.Exec(ctx, target, sandbox.ExecSpec{
		Cmd:         []string{"python3", sandbox.HostToContainerPath(hostRoot, tmp)},
		WorkDir:     sandbox.HostToContainerPath(hostRoot, workDir),
		Env:         env,
		Stdin:       pj,
		Timeout:     timeout,
		MaxOutput:   toolguard.FromEnv().MaxOutputBytes,
		KillOnAbort: true,
	})
	body := res.Output
	if res.OutputTruncated {
		body += "\n\n[output truncated at capture limit]"
	}
	if res.TimedOut {
		return body, fmt.Errorf("[command timed out (configured limit %s)]", timeout)
	}
	if res.Err != nil {
		return body, fmt.Errorf("[exit: %w]", res.Err)
	}
	return body, nil
}

// ---------- http:原生请求 + 代理 ----------

func (s *Server) runHTTPTool(ctx context.Context, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec httpExec
	_ = json.Unmarshal(execRaw, &spec)
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = "GET"
	}
	rawURL := renderTemplate(spec.URL, params, identity)
	if strings.TrimSpace(rawURL) == "" {
		return actool.Errorf("http url 为空"), nil
	}
	var bodyReader io.Reader
	if spec.Body != "" {
		bodyReader = strings.NewReader(renderTemplate(spec.Body, params, identity))
	}
	runCtx, cancel := context.WithTimeout(ctx, timeoutOr(spec.TimeoutMs, 30000))
	defer cancel()
	req, err := http.NewRequestWithContext(runCtx, method, rawURL, bodyReader)
	if err != nil {
		return actool.Errorf(maskSecrets(err.Error())), nil
	}
	httpidentity.Apply(req)
	for k, v := range spec.Headers {
		req.Header.Set(k, renderTemplate(v, params, identity))
	}
	client := &http.Client{Timeout: timeoutOr(spec.TimeoutMs, 30000)}
	tr, terr := s.httpProxyTransport(spec)
	if terr != nil {
		// 代理串解析不了就报错，不落到直连：operator 以为走了代理、实际裸奔出去
		// 是最坏的失败方式（审计 go-server-2-k7）。
		return actool.Errorf("代理配置无效: " + maskSecrets(terr.Error())), nil
	}
	if tr != nil {
		client.Transport = tr
	}
	resp, err := client.Do(req)
	if err != nil {
		if spec.UseRecordingProxy || strings.TrimSpace(spec.Proxy) == strings.TrimSpace(s.m.GlobalProxy()) {
			s.handleProxyToolFailure(runCtx, err)
		}
		return actool.Errorf("请求失败: " + maskSecrets(err.Error())), nil
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	out := map[string]any{"status": resp.StatusCode, "body": string(respBody)}
	b, _ := json.Marshal(out)
	return actool.Text(actool.Capture(tc, string(b))), nil
}

// httpProxyTransport builds a Transport for the http tool's proxy config, or nil
// (direct). use_recording_proxy routes through the recording proxy + trusts its CA.
//
// A proxy string that cannot be parsed is an error, never a silent fallback to a
// direct connection: the operator configured a proxy and must not get a bare
// request without knowing (audit go-server-2-k7).
func (s *Server) httpProxyTransport(spec httpExec) (*http.Transport, error) {
	proxyStr := strings.TrimSpace(spec.Proxy)
	var caFile string
	if spec.UseRecordingProxy {
		// ProxyAddr is already a complete URL while capture is enabled, and
		// returns the configured global proxy URL when capture is off. Keep both
		// forms intact (including socks5:// and credentials).
		if s.m.TrafficEnabled() {
			if addr := s.m.ProxyAddr(); addr != "" {
				proxyStr = addr
				caFile = s.m.ProxyCACert()
			}
		} else if global := strings.TrimSpace(s.m.GlobalProxy()); global != "" {
			proxyStr = global
		}
	}
	if proxyStr == "" {
		return nil, nil
	}
	pu, err := url.Parse(proxyStr)
	if err != nil {
		// 不把 url.Parse 的原始错误往下传：它的报错串带完整代理地址，口令里有空格
		// 时连打码都做不到（审计 go-server-11-k2 复审）。
		return nil, fmt.Errorf("代理地址格式无效（须为 http://、https:// 或 socks5:// 开头，地址里不能有空格）")
	}
	// Go 1.26+ supports http/https/socks5/socks5h in ProxyURL directly,
	// including proxy userinfo. Keep one code path so existing HTTP tool
	// behavior and proxy authentication remain unchanged.
	tr := &http.Transport{Proxy: http.ProxyURL(pu)}
	if caFile != "" {
		if pem, err := os.ReadFile(caFile); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool}
			}
		}
	}
	return tr, nil
}

// ---------- helpers ----------

func identity(s string) string { return s }

// shellQuote single-quotes a value for safe shell interpolation.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// renderTemplate replaces {name} placeholders with each param's rendered value.
// 单遍替换：所有 {k} 一次扫完，插进去的文本不再被别的参数重扫——否则参数值里的字面 {other} 会被替换成
// 另一个参数的值，模型只要在参数里写占位符就能闭合已加的引号、执行任意命令。
func renderTemplate(tmpl string, params map[string]any, quote func(string) string) string {
	pairs := make([]string, 0, len(params)*2)
	for k, v := range params {
		pairs = append(pairs, "{"+k+"}", quote(valToStr(v)))
	}
	return strings.NewReplacer(pairs...).Replace(tmpl)
}

// valToStr renders a param value: scalars as-is, arrays/objects as compact JSON.
func valToStr(v any) string {
	if sv, ok := scalarStr(v); ok {
		return sv
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// scalarStr returns (string, true) for scalar values, ("", false) for arrays/objects.
func scalarStr(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return fmt.Sprintf("%t", x), true
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprintf("%d", int64(x)), true
		}
		return fmt.Sprintf("%g", x), true
	case nil:
		return "", true
	default:
		return "", false
	}
}
