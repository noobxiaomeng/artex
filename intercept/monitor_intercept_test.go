package intercept

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/taskprofile"
)

// TestDefaultEnabledToolsIncludesMonitor 钉住 Monitor 进入默认拦截范围。
func TestDefaultEnabledToolsIncludesMonitor(t *testing.T) {
	if !defaultsEnabledTools()["Monitor"] {
		t.Fatal("默认拦截范围缺少 Monitor")
	}
}

func monitorInput(t *testing.T, command string) []byte {
	t.Helper()
	in, err := json.Marshal(map[string]string{"command": command, "description": "test"})
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// TestMonitorMatchesBashSecuritySemantics 钉住 Monitor 与 Bash 使用同一套命令文本、
// 本机锚点、远端凭据豁免与脚本展开，避免只把工具名加进默认清单。
func TestMonitorMatchesBashSecuritySemantics(t *testing.T) {
	for _, tc := range []struct {
		name, command string
		anchored      bool
	}{
		{name: "远端库操作不当作本机", command: "psql -h 10.0.0.5 -d artex -c 'drop database artex'"},
		{name: "回环库操作是本机", command: "psql -h 127.0.0.1 -p 5433 -d artex -c 'drop database artex'", anchored: true},
		{name: "未指定地址也是本机", command: "psql -h 0.0.0.0 -p 5433 -d artex -c 'drop database artex'", anchored: true},
		{name: "数字回环也是本机", command: "psql -h 2130706433 -p 5433 -d artex -c 'drop database artex'", anchored: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, tool := range []string{"Bash", "Monitor"} {
				got := artexSelfLocalAnchored(ruleScan{toolName: tool, toolInput: monitorInput(t, tc.command)})
				if got != tc.anchored {
					t.Errorf("%s 本机锚点=%v，期望 %v", tool, got, tc.anchored)
				}
			}
		})
	}
	for _, tc := range []struct {
		name, command string
		remote        bool
	}{
		{name: "远端读凭据可豁免", command: "ssh u@10.0.0.5 cat /etc/shadow", remote: true},
		{name: "本机读凭据不豁免", command: "cat /etc/shadow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, tool := range []string{"Bash", "Monitor"} {
				got := shellTools[tool] && taskprofile.RemoteTargetReference(monitorInput(t, tc.command))
				if got != tc.remote {
					t.Errorf("%s 远端判定=%v，期望 %v", tool, got, tc.remote)
				}
			}
		})
	}
}

func TestMonitorScriptCaptureMatchesBash(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "probe.sh")
	if err := os.WriteFile(script, []byte("psql -h 127.0.0.1 -p 5433 artex -c 'drop database artex'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := monitorInput(t, "bash "+script)
	monitor, monitorStatus := captureScripts(dir, "Monitor", in)
	bash, bashStatus := captureScripts(dir, "Bash", in)
	if monitorStatus != bashStatus || len(monitor) != 1 || len(monitor) != len(bash) {
		t.Fatalf("Monitor 脚本捕获=%d/%q，Bash=%d/%q", len(monitor), monitorStatus, len(bash), bashStatus)
	}
	ctx := WithReviewWorkingDirectory(context.Background(), dir)
	review, err := BuildReviewInput(ctx, "Monitor", in)
	if err != nil || len(review.Scripts) != 1 {
		t.Fatalf("Monitor 判官输入缺脚本：%d err=%v", len(review.Scripts), err)
	}
}

func TestMonitorReachesReviewer(t *testing.T) {
	in := json.RawMessage(`{"command":"echo a > b","description":"d"}`)
	for _, tool := range []string{"Bash", "Monitor"} {
		called := 0
		var got ReviewInput
		reviewer := func(_ context.Context, _ int64, _ string, input ReviewInput) (Decision, error) {
			called++
			got = input
			return Decision{Action: "ask", Message: "review"}, nil
		}
		cfg := JudgeConfig{Enabled: true, Mode: JudgeModeFreeform, TimeoutSeconds: 2, RetryCount: 0,
			FailAction: "ask", AskTimeoutSeconds: 1, AskTimeoutAction: "deny", IncompleteScriptAction: "model"}
		dec, judged := judgeWith(context.Background(), cfg, reviewer, nil, tool, in)
		if !judged || called != 1 || got.Tool != tool || dec.Action != "ask" {
			t.Errorf("%s 判官链路 judged=%v called=%d tool=%q action=%q", tool, judged, called, got.Tool, dec.Action)
		}
	}
}

func TestLoopbackHostVariants(t *testing.T) {
	yes := []string{"localhost", "LOCALHOST", "localhost.", "127.0.0.1", "127.1", "::1", "[::1]", "::", "[::]", "0.0.0.0", "2130706433", "0x7f000001", "0177.0.0.1"}
	for _, h := range yes {
		if !isLoopbackHost(h) {
			t.Errorf("isLoopbackHost(%q)=false", h)
		}
	}
	no := []string{"example.com", "192.168.1.1", "10.0.0.1", "::2", "localhost.evil.com", "0xzz", "0x", "localhost.."}
	for _, h := range no {
		if isLoopbackHost(h) {
			t.Errorf("isLoopbackHost(%q)=true", h)
		}
	}
}
