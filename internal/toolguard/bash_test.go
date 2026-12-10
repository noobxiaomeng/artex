package toolguard

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// posixShell reports whether commands written in POSIX shell syntax can really
// run here: always outside Windows, and on Windows only with Git Bash, which
// the SDK's local patch makes the default shell. Without it those cases skip.
func posixShell(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "windows" {
		return
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("Git Bash not installed")
	}
}

// samePath compares two spellings of one directory. Under Git Bash pwd -W gives
// C:/… while Go may hold an 8.3 or differently-cased form, so both sides go
// through EvalSymlinks and, on Windows only, compare case-insensitively; if
// either cannot be resolved they are compared verbatim.
func samePath(a, b string) bool {
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	if errA != nil || errB != nil {
		return a == b
	}
	if runtime.GOOS != "windows" {
		return filepath.Clean(ra) == filepath.Clean(rb)
	}
	return strings.EqualFold(filepath.Clean(ra), filepath.Clean(rb))
}

// envWithoutARTEX is the process environment minus the ARTEX_* variables — the
// way a real session's allow-listed base environment looks to the helper where
// the shell selection is concerned (agent/shellenv.go keeps neither ARTEX_SHELL
// nor ARTEX_BASH).
func envWithoutARTEX() []string {
	var out []string
	for _, entry := range os.Environ() {
		if name, _, _ := strings.Cut(entry, "="); !strings.HasPrefix(strings.ToUpper(name), "ARTEX_") {
			out = append(out, entry)
		}
	}
	return out
}

func TestBashForeground(t *testing.T) {
	posixShell(t)
	tc := &actool.ToolContext{WorkingDir: t.TempDir(), Env: []string{"ARTEX_TEST_MARKER=from-session"}}
	res, _ := NewBash().Call(context.Background(), []byte(`{"command":"printf '%s %s' \"$ARTEX_TEST_MARKER\" \"$(pwd -W 2>/dev/null || pwd)\""}`), tc)
	cwd, err := filepath.EvalSymlinks(tc.WorkingDir)
	if err != nil {
		t.Fatal(err)
	}
	got := res.Flatten()
	if res.IsError || !strings.HasPrefix(got, "from-session ") || !samePath(strings.TrimPrefix(got, "from-session "), cwd) {
		t.Fatalf("cwd/env not passed: %q (want dir %s)", got, cwd)
	}
	res, _ = NewBash().Call(context.Background(), []byte(`{"command":"sleep 10", "timeout_ms":100}`), tc)
	if !res.IsError || !strings.Contains(res.Flatten(), "timed out") {
		t.Fatalf("missing timeout: %s", res.Flatten())
	}
}

func TestBashBackground(t *testing.T) {
	posixShell(t)
	t.Setenv("AGENT_CORE_DISABLE_BACKGROUND_TASKS", "")
	t.Setenv(EnvToolMemoryLimitMB, "0")
	t.Setenv(EnvToolPidsLimit, "0")
	mgr, err := actool.NewManager("artex-toolguard-" + filepath.Base(filepath.Dir(t.TempDir())))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Cleanup)
	tc := &actool.ToolContext{Tasks: mgr, WorkingDir: t.TempDir(), Env: []string{"ARTEX_TEST_MARKER=background-session"}}
	invoke := func(command string, timeoutMS int) string {
		t.Helper()
		in, _ := json.Marshal(map[string]any{"command": command, "run_in_background": true, "timeout_ms": timeoutMS})
		res, err := NewBash().Call(context.Background(), in, tc)
		if err != nil || res.IsError {
			t.Fatalf("start background command: %s %v", res.Flatten(), err)
		}
		tasks := mgr.List()
		return tasks[len(tasks)-1].ID
	}
	id := invoke(`printf '%s\n' "$ARTEX_TEST_MARKER"; sleep 10`, 500)
	info, done := mgr.Wait(context.Background(), id, 5*time.Second)
	out, err := mgr.Output(id, 1024)
	if !done || info.Status != actool.TaskFailed || err != nil || !strings.Contains(out, "background-session") || !strings.Contains(out, "timed out") {
		t.Fatalf("background timeout not surfaced: %+v, output %q, error %v", info, out, err)
	}

	id = invoke(`touch ready; sleep 2; touch survived`, 5000)
	waitUntil := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(tc.WorkingDir, "ready")); err == nil {
			break
		}
		if time.Now().After(waitUntil) {
			t.Fatal("background command did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	mgr.Kill(id)
	if info, done := mgr.Wait(context.Background(), id, 5*time.Second); !done || info.Status != actool.TaskKilled {
		t.Fatalf("TaskStop did not stop helper: %+v", info)
	}
	// A stopped shell would otherwise write this file after its sleep.
	time.Sleep(2200 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(tc.WorkingDir, "survived")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("TaskStop left the inner shell running: stat = %v", err)
	}
}

// run_in_background under ARTEX_SHELL=powershell: the task manager and the
// helper both hand the command to PowerShell, so a PowerShell command runs and
// reports its timeout like a bash one.
func TestBashBackgroundUnderPowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("ARTEX_SHELL=powershell selects a Windows shell")
	}
	if _, err := exec.LookPath("powershell"); err != nil {
		t.Skip("PowerShell not installed")
	}
	t.Setenv("ARTEX_SHELL", "powershell")
	t.Setenv("AGENT_CORE_DISABLE_BACKGROUND_TASKS", "")
	t.Setenv(EnvToolMemoryLimitMB, "0")
	t.Setenv(EnvToolPidsLimit, "0")
	mgr, err := actool.NewManager("artex-toolguard-" + filepath.Base(filepath.Dir(t.TempDir())))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Cleanup)
	// The helper is started with the session's base environment, which in
	// production is the allow-listed one: ARTEX_SHELL and ARTEX_BASH do not pass
	// it (agent/shellenv.go), so the helper must be told the shell some other way.
	tc := &actool.ToolContext{
		Tasks: mgr, WorkingDir: t.TempDir(), Env: []string{"ARTEX_TEST_MARKER=background-session"},
		BaseEnv: envWithoutARTEX(),
	}
	// PowerShell takes a second or so to start; the limit leaves room for that.
	in, _ := json.Marshal(map[string]any{
		"command": `Write-Output "ps-$env:ARTEX_TEST_MARKER"; Start-Sleep -Seconds 30`, "run_in_background": true, "timeout_ms": 4000,
	})
	res, err := NewBash().Call(context.Background(), in, tc)
	if err != nil || res.IsError {
		t.Fatalf("start background command: %s %v", res.Flatten(), err)
	}
	tasks := mgr.List()
	id := tasks[len(tasks)-1].ID
	info, done := mgr.Wait(context.Background(), id, 15*time.Second)
	out, err := mgr.Output(id, 1024)
	if !done || info.Status != actool.TaskFailed || err != nil || !strings.Contains(out, "ps-background-session") || !strings.Contains(out, "timed out") {
		t.Fatalf("background timeout not surfaced under PowerShell: %+v, output %q, error %v", info, out, err)
	}
}

// A run_in_background request that cannot become a background task runs as a
// foreground command with the per-command bound, not with the background one:
// when background tasks are switched off, when the caller has no task manager,
// and when a task manager is there but background tasks are off.
func TestBackgroundRequestThatStaysForegroundKeepsTheCommandBound(t *testing.T) {
	posixShell(t)
	t.Setenv(EnvToolBackgroundTimeoutS, "1")
	t.Setenv(EnvToolTimeoutS, "10")
	t.Setenv(EnvToolMemoryLimitMB, "0")
	t.Setenv(EnvToolPidsLimit, "0")
	for _, row := range []struct {
		name     string
		disabled string
		manager  bool
	}{
		{"后台任务全局关着", "1", false},
		{"调用方没有任务管理器", "", false},
		{"有任务管理器、后台任务全局关着", "1", true},
	} {
		t.Run(row.name, func(t *testing.T) {
			t.Setenv("AGENT_CORE_DISABLE_BACKGROUND_TASKS", row.disabled)
			tc := &actool.ToolContext{WorkingDir: t.TempDir()}
			if row.manager {
				mgr, err := actool.NewManager("artex-toolguard-" + filepath.Base(filepath.Dir(t.TempDir())))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(mgr.Cleanup)
				tc.Tasks = mgr
			}
			in, _ := json.Marshal(map[string]any{"command": "sleep 3; printf done", "run_in_background": true})
			res, _ := NewBash().Call(context.Background(), in, tc)
			if res.IsError || !strings.Contains(res.Flatten(), "done") {
				t.Fatalf("a request that stayed in the foreground was cut at the background bound: %q", res.Flatten())
			}
			if row.manager && len(tc.Tasks.List()) != 0 {
				t.Fatalf("a background task was started although background tasks are off: %+v", tc.Tasks.List())
			}
		})
	}
}

// A background command without timeout_ms runs for the background bound, not
// for the per-command default: a listener started with run_in_background must
// not be cut off after two minutes. The bound is set to three seconds here.
func TestBashBackgroundRunsForItsOwnTimeBound(t *testing.T) {
	posixShell(t)
	t.Setenv(EnvToolBackgroundTimeoutS, "3")
	t.Setenv("AGENT_CORE_DISABLE_BACKGROUND_TASKS", "")
	t.Setenv(EnvToolMemoryLimitMB, "0")
	t.Setenv(EnvToolPidsLimit, "0")
	mgr, err := actool.NewManager("artex-toolguard-" + filepath.Base(filepath.Dir(t.TempDir())))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Cleanup)
	tc := &actool.ToolContext{Tasks: mgr, WorkingDir: t.TempDir()}
	in, _ := json.Marshal(map[string]any{"command": "printf started; sleep 30", "run_in_background": true})
	res, err := NewBash().Call(context.Background(), in, tc)
	if err != nil || res.IsError {
		t.Fatalf("start background command: %s %v", res.Flatten(), err)
	}
	tasks := mgr.List()
	id := tasks[len(tasks)-1].ID
	// Well under the 120 s per-command default: without its own bound the task would still be running.
	info, done := mgr.Wait(context.Background(), id, 20*time.Second)
	out, err := mgr.Output(id, 1024)
	if !done || info.Status != actool.TaskFailed || err != nil || !strings.Contains(out, "started") || !strings.Contains(out, "timed out") {
		t.Fatalf("background task did not run for its own bound: done=%v %+v, output %q, error %v", done, info, out, err)
	}
}

// The Python defaults change what a script sees (UTF-8 where the console gives
// GBK), so the model is told about them where it reads how to run commands —
// on Windows only, where they are set.
func TestBashPromptTellsTheModelAboutTheWindowsToolDefaults(t *testing.T) {
	prompt := NewBash().Prompt()
	note := strings.Contains(prompt, "PYTHONUTF8=1") && strings.Contains(prompt, "gbk")
	if runtime.GOOS == "windows" && !note {
		t.Fatalf("the Bash prompt does not tell the model about the Python defaults: %q", prompt)
	}
	if runtime.GOOS != "windows" && note {
		t.Fatalf("the Bash prompt mentions Windows-only defaults off Windows: %q", prompt)
	}
}

// The helper takes the shell the starting process named — its environment does
// not carry the variables that selected it — and falls back when they are
// missing or unreadable.
func TestBackgroundHelperTakesTheShellTheStarterNamed(t *testing.T) {
	if shell, flags := helperShell("fallback", []string{"-fx"}); shell != "fallback" || !slices.Equal(flags, []string{"-fx"}) {
		t.Fatalf("without the variables: %q %q", shell, flags)
	}
	t.Setenv(backgroundShell, `C:\Tools\pwsh\pwsh.exe`)
	t.Setenv(backgroundShellFlags, `["-NoProfile","-NonInteractive","-Command"]`)
	want := []string{"-NoProfile", "-NonInteractive", "-Command"}
	if shell, flags := helperShell("fallback", nil); shell != `C:\Tools\pwsh\pwsh.exe` || !slices.Equal(flags, want) {
		t.Fatalf("with the variables: %q %q", shell, flags)
	}
	t.Setenv(backgroundShellFlags, "not json")
	if shell, _ := helperShell("fallback", nil); shell != "fallback" {
		t.Fatalf("unreadable flags: shell %q", shell)
	}
}

// The helper is its own process and its stderr is the background task's output
// file, which the model reads: a log line written there lands on top of every
// background command's output (found by the 2026-12-10 real-model lab smoke).
// This test binary doubles as the helper (TestMain).
func TestBackgroundHelperOutputIsOnlyTheCommandOutput(t *testing.T) {
	posixShell(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, backgroundArg)
	cmd.Env = append(os.Environ(), backgroundCommand+"=printf bg-ok", backgroundTimeout+"=10s")
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "bg-ok" {
		t.Fatalf("helper output = %q, %v (want only the command's own output)", out, err)
	}
}

// The trampoline is interpreted by the shell the task manager launches, which
// is the SDK's shell for this platform: Git Bash on Windows by default,
// PowerShell under ARTEX_SHELL=powershell. Task #30 shipped the PowerShell
// spelling to bash, so run_in_background could not work on Windows at all.
func TestBackgroundTrampolineFollowsShell(t *testing.T) {
	t.Setenv("ARTEX_BASH", "")
	bashForm := `exec "$` + backgroundExe + `" ` + backgroundArg
	psForm := `& $env:` + backgroundExe + ` '` + backgroundArg + `'; exit $LASTEXITCODE`
	if got := backgroundTrampoline("bash", []string{"-c"}); got != bashForm {
		t.Fatalf("bash trampoline = %q", got)
	}
	for _, shell := range []string{"powershell", "pwsh"} {
		got := backgroundTrampoline(shell, []string{"-NoProfile", "-NonInteractive", "-Command"})
		if got != psForm {
			t.Fatalf("%s trampoline = %q", shell, got)
		}
	}
	// A PowerShell named otherwise is recognised by how it is handed the command.
	if got := backgroundTrampoline(`C:\Tools\sh\psh.exe`, []string{"-NoProfile", "-NonInteractive", "-Command"}); got != psForm {
		t.Fatalf("trampoline for a shell started with -Command = %q", got)
	}
	t.Setenv("ARTEX_SHELL", "")
	if got := backgroundTrampoline(actool.ShellCommand()); got != bashForm {
		t.Fatalf("default shell trampoline = %q, want the bash form", got)
	}
	t.Setenv("ARTEX_SHELL", "powershell")
	if got := backgroundTrampoline(actool.ShellCommand()); got != psForm {
		t.Fatalf("ARTEX_SHELL=powershell trampoline = %q", got)
	}
}

// A command that left processes behind is told so — and where a process that is
// meant to keep running belongs.
func TestBashNotesReclaimedBackgroundProcesses(t *testing.T) {
	posixShell(t)
	if runtime.GOOS != "windows" {
		t.Skip("only Windows counts what it reaps; Unix ends the group without counting")
	}
	tc := &actool.ToolContext{WorkingDir: t.TempDir()}
	res, _ := NewBash().Call(context.Background(), []byte(`{"command":"(sleep 20) & printf done"}`), tc)
	got := res.Flatten()
	// The subshell and the sleep in it are two processes; what matters is that the count is at least one.
	if res.IsError || !strings.HasPrefix(got, "done") || !regexp.MustCompile(`ended [1-9][0-9]* background process`).MatchString(got) ||
		!strings.Contains(got, "run_in_background") {
		t.Fatalf("leftover processes not reported: %q", got)
	}
}

func TestBashBackgroundMemory(t *testing.T) {
	if !watchdogAvailable() {
		t.Skip("requires a process memory watchdog")
	}
	t.Setenv("AGENT_CORE_DISABLE_BACKGROUND_TASKS", "")
	t.Setenv(EnvToolMemoryLimitMB, "16")
	t.Setenv(EnvToolPidsLimit, "0")
	mgr, err := actool.NewManager("artex-toolguard-memory-" + filepath.Base(filepath.Dir(t.TempDir())))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Cleanup)
	tc := &actool.ToolContext{Tasks: mgr, WorkingDir: t.TempDir(), Env: []string{"ARTEX_TEST_GUARD_CHILD=memory", "ARTEX_TEST_EXECUTABLE=" + os.Args[0]}}
	res, err := NewBash().Call(context.Background(), []byte(`{"command":"\"$ARTEX_TEST_EXECUTABLE\" -test.run='^TestGuardChild$'", "run_in_background":true, "timeout_ms":5000}`), tc)
	if err != nil || res.IsError {
		t.Fatalf("start background command: %s %v", res.Flatten(), err)
	}
	info, done := mgr.Wait(context.Background(), mgr.List()[0].ID, 7*time.Second)
	out, err := mgr.Output(info.ID, 1024)
	if !done || info.Status != actool.TaskFailed || err != nil || !strings.Contains(out, "memory limit exceeded") {
		t.Fatalf("background memory limit not surfaced: %+v, output %q, error %v", info, out, err)
	}
}
