package toolguard

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// bashWindowsToolDefaultsNote tells the model what the platform sets in the
// shell it starts (agent/toolenv.go): the defaults save it the -X utf8 prefix,
// and they change how a script has to read the output of native commands.
const bashWindowsToolDefaultsNote = " The shell environment on this host already sets PYTHONUTF8=1 and PYTHONIOENCODING=utf-8 (no -X utf8 needed): Python reads files and pipes as UTF-8." +
	" The output of native Windows commands (ipconfig, net, tasklist, reg, systeminfo) is GBK — decode it with encoding='gbk' or errors='replace', or work on bytes." +
	" curl uses the platform's .curlrc through CURL_HOME; curl certificates behind the proxy are checked on a best-effort basis."

// NewBash keeps the SDK permission floor but runs commands through ARTEX's guard.
func NewBash() actool.CoreTool {
	base := actool.NewBash()
	schema := maps.Clone(base.InputSchema())
	props := maps.Clone(schema["properties"].(map[string]any))
	if _, ok := props["run_in_background"]; ok {
		// The bound is in the description because it is not the per-command one: without it
		// a listener asked for with run_in_background would be assumed to die in two minutes.
		props["run_in_background"] = map[string]any{"type": "boolean", "description": fmt.Sprintf(
			"Run asynchronously; read output with TaskOutput and stop it with TaskStop. Use this for anything meant to keep running (a server, a listener, a long run) "+
				"and make that process the command itself: a background task lives up to %s unless timeout_ms says less, ends with the current session, "+
				"and the same memory limit applies. A process a command leaves behind is normally ended with that command (`cmd &` inside a background task included).",
			FromEnv().ResolveBackgroundTimeout(0))}
	}
	props["timeout_ms"] = map[string]any{"type": "integer", "description": "Command timeout in milliseconds (operator-configured default, normally 120000)."}
	schema["properties"] = props
	prompt := strings.Replace(base.Prompt(), "A timeout (default 120s, max 600s) applies.", "Commands are terminated at their timeout instead of moving to the background.", 1)
	if runtime.GOOS == "windows" {
		prompt += bashWindowsToolDefaultsNote
	}
	return actool.Build(actool.Spec{
		Name:        base.Name(),
		Description: base.Description(),
		Prompt:      prompt,
		Schema:      schema,
		ReadOnly:    base.IsReadOnly,
		Concurrent:  base.IsConcurrencySafe,
		Permissions: base.CheckPermissions,
		Run:         runGuardedBash,
	})
}

func runGuardedBash(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Command         string `json:"command"`
		TimeoutMS       int    `json:"timeout_ms"`
		RunInBackground bool   `json:"run_in_background"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}

	// Custom command tools can invoke this handler directly, outside norma's
	// permission pipeline. Always enforce the same catastrophic-command floor.
	if dec := actool.NewBash().CheckPermissions(ctx, input, permission.Context{}); dec.Behavior == permission.Deny {
		return actool.Errorf(dec.Message), nil
	}
	cfg := FromEnv()
	if mgr := sandbox.Default(); mgr != nil && mgr.Enabled() {
		return runGuardedBashSandbox(ctx, mgr, tc, cfg, in.Command, in.TimeoutMS, in.RunInBackground)
	}
	if runsInBackground(in.RunInBackground, tc) {
		// A background task is how a process outlives one command: it gets a bound of its own.
		return runGuardedBashBackground(tc, cfg, in.Command, cfg.ResolveBackgroundTimeout(in.TimeoutMS))
	}
	timeout := cfg.ResolveTimeout(in.TimeoutMS)
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	shell, flags := actool.ShellCommand()
	cmd := exec.Command(shell, append(flags, in.Command)...)
	if tc != nil {
		cmd.Dir = tc.WorkingDir
		cmd.Env = mergedEnv(tc.BaseEnv, tc.Env)
	}

	res := Run(cctx, cfg, cmd)
	out := actool.Capture(tc, res.Output)
	if res.OutputTruncated {
		out += outputLimitNote
	}
	if res.MemoryKilled {
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		return actool.Errorf(out + "\n\n" + FormatMemoryKilled(res.PeakMemoryBytes, res.MemoryLimitBytes, res.KilledByCgroup)), nil
	}
	if res.TimedOut {
		return actool.Errorf(out + timeoutNote(timeout)), nil
	}
	if ctx.Err() != nil {
		return actool.Errorf("Error: " + ctx.Err().Error()), nil
	}
	// The command is over and took its leftovers with it; say so, or a missing
	// daemon reads as "the service did not start" and another one gets launched.
	if left := res.Reclaimed; left > 0 {
		out += fmt.Sprintf("\n\n[ended %d background process(es) this command left behind; to keep a process running, start it as its own command with run_in_background]", left)
	}
	if res.Err != nil {
		if res.ExitCode >= 0 {
			if strings.TrimSpace(out) == "" {
				out = "(no output)"
			}
			return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, res.ExitCode)), nil
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[failed to run: %v]", out, res.Err)), nil
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(out), nil
}

func mergedEnv(base, extra []string) []string {
	if base == nil {
		base = os.Environ()
	}
	return append(append([]string{}, base...), extra...)
}

func timeoutNote(limit time.Duration) string {
	return fmt.Sprintf("\n\n[command timed out (configured limit %s)]", limit)
}

// runsInBackground reports whether a run_in_background request really becomes
// a background task: background tasks are enabled and the caller has a task
// manager. Otherwise the command runs in the foreground, with the per-command
// bound.
func runsInBackground(requested bool, tc *actool.ToolContext) bool {
	return requested && tc != nil && tc.Tasks != nil && !actool.BackgroundTasksDisabled()
}

func runGuardedBashSandbox(ctx context.Context, mgr *sandbox.Manager, tc *actool.ToolContext, cfg Config, command string, requestedMS int, background bool) (actool.Result, error) {
	target, ok := sandbox.TargetFrom(ctx)
	ephemeral := false
	if !ok {
		target = sandbox.Target{Scope: sandbox.ScopeEphemeral, OwnerID: fmt.Sprintf("bash-%d", time.Now().UnixNano())}
		ephemeral = true
		defer func() {
			rctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = mgr.Remove(rctx, target)
		}()
	}
	containerWorkDir := sandbox.ContainerWorkDir
	if tc != nil && tc.WorkingDir != "" {
		containerWorkDir = sandbox.HostToContainerPath(mgr.Config().LocalRootFor(target), tc.WorkingDir)
	}
	if background && !ephemeral && runsInBackground(background, tc) {
		return runGuardedBashBackgroundSandbox(tc, mgr, target, containerWorkDir, cfg, command, cfg.ResolveBackgroundTimeout(requestedMS))
	}
	timeout := cfg.ResolveTimeout(requestedMS)
	var extraEnv []string
	if tc != nil && len(tc.Env) > 0 {
		extraEnv = append(extraEnv, tc.Env...)
	}
	res := mgr.Exec(ctx, target, sandbox.ExecSpec{
		Cmd:         []string{"bash", "-c", command},
		WorkDir:     containerWorkDir,
		Env:         extraEnv,
		Timeout:     timeout,
		MaxOutput:   cfg.MaxOutputBytes,
		KillOnAbort: true,
	})
	out := actool.Capture(tc, res.Output)
	if res.OutputTruncated {
		out += outputLimitNote
	}
	if res.TimedOut {
		return actool.Errorf(out + timeoutNote(timeout)), nil
	}
	if ctx.Err() != nil {
		return actool.Errorf("Error: " + ctx.Err().Error()), nil
	}
	if res.Err != nil {
		if res.ExitCode >= 0 {
			if strings.TrimSpace(out) == "" {
				out = "(no output)"
			}
			return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, res.ExitCode)), nil
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[failed to run in sandbox: %v]", out, res.Err)), nil
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(out), nil
}
