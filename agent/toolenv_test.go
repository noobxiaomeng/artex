package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func envValue(env []string, name string) (string, bool) {
	for _, e := range env {
		if k, v, ok := strings.Cut(e, "="); ok && strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

// clearToolEnv 清掉机器自己的这几条环境变量，免得「平台设了就用平台的」把结果吃掉。
func clearToolEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"CURL_HOME", "PYTHONIOENCODING", "PYTHONUTF8", shellEnvAllowVar} {
		t.Setenv(name, "")
	}
}

// Windows 上的三条默认值来自任务 #30：curl 经录制代理时吊销检查失败（32 道题的提示没拿到）、Python 在中文
// Windows 上按 GBK 输入输出（模型自己加了 112 次 -X utf8 前缀）。
func TestLocalToolEnvWindowsDefaults(t *testing.T) {
	clearToolEnv(t)
	env := localToolEnv("socks5://10.0.0.1:1080", "", t.TempDir(), true)
	if v, ok := envValue(env, "HTTP_PROXY"); !ok || v != "socks5://10.0.0.1:1080" {
		t.Fatalf("proxy entries lost: %v", env)
	}
	home, ok := envValue(env, "CURL_HOME")
	if !ok {
		t.Fatalf("CURL_HOME not set: %v", env)
	}
	body, err := os.ReadFile(filepath.Join(home, ".curlrc"))
	// 写成字面量：内容变了这里要跟着红。best-effort：发不出吊销查询时放行，证书确实被吊销仍然拒绝。
	if err != nil || strings.TrimSpace(string(body)) != "ssl-revoke-best-effort" {
		t.Fatalf(".curlrc = %q, %v (want ssl-revoke-best-effort)", body, err)
	}
	if v, _ := envValue(env, "PYTHONIOENCODING"); v != "utf-8" {
		t.Fatalf("PYTHONIOENCODING = %q", v)
	}
	if v, _ := envValue(env, "PYTHONUTF8"); v != "1" {
		t.Fatalf("PYTHONUTF8 = %q", v)
	}
}

// 没有代理也照设：直接出网时吊销检查照样可能失败，GBK 照样报错。
func TestLocalToolEnvWithoutProxyStillSetsDefaults(t *testing.T) {
	clearToolEnv(t)
	env := localToolEnv("", "", t.TempDir(), true)
	for _, name := range []string{"CURL_HOME", "PYTHONIOENCODING", "PYTHONUTF8"} {
		if _, ok := envValue(env, name); !ok {
			t.Fatalf("%s missing without a proxy: %v", name, env)
		}
	}
}

// 平台进程的环境里设了就用平台的那一份，并且一定送到 shell 里——哪怕这个名字过不了 shell 环境的白名单
// （PYTHON* 不在白名单里，CURL_HOME 在）：以前过不了白名单的运维设置会被静默换成默认值。
func TestLocalToolEnvDeliversWhatThePlatformSets(t *testing.T) {
	t.Setenv(shellEnvAllowVar, "")
	t.Setenv("CURL_HOME", "C:/ops/curl")
	t.Setenv("PYTHONIOENCODING", "gbk")
	t.Setenv("PYTHONUTF8", "0")
	// 前提：白名单确实不会把这两条带进 shell 的基底环境。
	for _, name := range []string{"PYTHONIOENCODING", "PYTHONUTF8"} {
		if _, ok := envValue(shellBaseEnv(), name); ok {
			t.Fatalf("precondition broken: %s passes the allow-list now", name)
		}
	}
	dataDir := t.TempDir()
	env := localToolEnv("", "", dataDir, true)
	for name, want := range map[string]string{"CURL_HOME": "C:/ops/curl", "PYTHONIOENCODING": "gbk", "PYTHONUTF8": "0"} {
		if v, ok := envValue(env, name); !ok || v != want {
			t.Fatalf("%s = %q, set=%v (want the platform's %q)", name, v, ok, want)
		}
	}
	if _, err := os.Stat(filepath.Join(dataDir, toolHomeName, ".curlrc")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a platform CURL_HOME must not get a platform-written .curlrc: %v", err)
	}
}

// 这三条是 Windows 的问题，别的平台上不加，代理照旧。
func TestLocalToolEnvElsewhereIsJustTheProxy(t *testing.T) {
	clearToolEnv(t)
	if env := localToolEnv("", "", t.TempDir(), false); env != nil {
		t.Fatalf("no proxy and not Windows must stay nil, got %v", env)
	}
	env := localToolEnv("http://127.0.0.1:8788", "", t.TempDir(), false)
	for _, name := range []string{"CURL_HOME", "PYTHONIOENCODING", "PYTHONUTF8"} {
		if _, ok := envValue(env, name); ok {
			t.Fatalf("%s must not be set off Windows: %v", name, env)
		}
	}
	if _, ok := envValue(env, "HTTP_PROXY"); !ok {
		t.Fatalf("proxy entries lost: %v", env)
	}
}

// .curlrc 内容相同就不重写（每次建会话都会问一遍）；被改了或删了会重新写回去；没有数据目录就不写。
func TestEnsureCurlHomeIsIdempotent(t *testing.T) {
	if _, ok := ensureCurlHome(""); ok {
		t.Fatal("no data dir: nothing to write")
	}
	dataDir := t.TempDir()
	dir, ok := ensureCurlHome(dataDir)
	if !ok {
		t.Fatal("first call failed")
	}
	rc := filepath.Join(dir, ".curlrc")
	first, err := os.Stat(rc)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if second, ok := ensureCurlHome(dataDir); !ok || second != dir {
		t.Fatalf("second call: dir=%q ok=%v", second, ok)
	}
	again, err := os.Stat(rc)
	if err != nil {
		t.Fatal(err)
	}
	if !first.ModTime().Equal(again.ModTime()) {
		t.Fatal("rewrote an identical .curlrc")
	}
	if err := os.WriteFile(rc, []byte("something else"), 0o644); err != nil {
		t.Fatal(err)
	}
	ensureCurlHome(dataDir)
	if body, _ := os.ReadFile(rc); strings.TrimSpace(string(body)) != "ssl-revoke-best-effort" {
		t.Fatalf("changed .curlrc not restored: %q", body)
	}
	os.Remove(rc)
	ensureCurlHome(dataDir)
	if body, err := os.ReadFile(rc); err != nil || strings.TrimSpace(string(body)) != "ssl-revoke-best-effort" {
		t.Fatalf("deleted .curlrc not rewritten: %q, %v", body, err)
	}
	leftovers, _ := filepath.Glob(filepath.Join(dir, ".curlrc-*.tmp"))
	if len(leftovers) != 0 {
		t.Fatalf("temp files left behind: %v", leftovers)
	}
}

// TestRolesShellGetsToolDefaults 四个角色（主 agent / 执行者 / 对话 / 规划者）各走一次真实入口：假模型让 Bash 打印这三条变量。
// Windows 上它们必须齐、curl 的配置文件也要在数据目录里生成出来；别的平台上不出现。机器自己的环境先清掉，
// 免得「已设置的不覆盖」把结果吃掉。
func TestRolesShellGetsToolDefaults(t *testing.T) {
	defer profileNetStubAugment(t)()
	clearToolEnv(t)
	command := "echo io=[$PYTHONIOENCODING] utf8=[$PYTHONUTF8] curl_home=[$CURL_HOME]"
	roles := []struct {
		name string
		run  func(ctx context.Context, prov llm.Provider, dataDir string, ts *db.ExplorationStore, taskID int64, intent *db.Node) error
	}{
		{"worker", func(ctx context.Context, prov llm.Provider, dataDir string, ts *db.ExplorationStore, taskID int64, intent *db.Node) error {
			w := NewWorker(prov, "test-model", dataDir, nil, 0, 3)
			w.SetRunTimeout(30 * time.Second)
			_, _, err := w.Execute(ctx, "worker", taskID, nil, ts, intent, nil, nil, nil, nil)
			return err
		}},
		{"planner", func(ctx context.Context, prov llm.Provider, dataDir string, ts *db.ExplorationStore, taskID int64, intent *db.Node) error {
			p := NewPlanner(prov, "test-model", dataDir, nil, 0, 3)
			_, _, err := p.Plan(ctx, taskID, nil, ts, "打印环境变量", nil, nil)
			return err
		}},
		{"mainagent", func(ctx context.Context, prov llm.Provider, dataDir string, ts *db.ExplorationStore, taskID int64, intent *db.Node) error {
			m := NewMainAgent(prov, "test-model", dataDir, nil, 0, 3)
			_, err := m.Chat(ctx, taskID, 0, nil, ts, "打印环境变量", "开始", nil, nil, nil, nil, nil)
			return err
		}},
		{"chat", func(ctx context.Context, prov llm.Provider, dataDir string, ts *db.ExplorationStore, taskID int64, intent *db.Node) error {
			c := NewChatAgent(prov, "test-model", dataDir, nil, 100000)
			_, err := c.Chat(ctx, "mainagent", "conv-toolenv", "打印环境变量", 3, time.Minute, false, nil)
			return err
		}},
	}
	for _, role := range roles {
		t.Run(role.name, func(t *testing.T) {
			dataDir := t.TempDir()
			provider := &shellEnvScriptedProvider{command: command}
			_, ts, taskID, intent := profileNetStore(t)
			if err := role.run(t.Context(), provider, dataDir, ts, taskID, intent); err != nil {
				t.Fatalf("%s: %v", role.name, err)
			}
			if len(provider.requests) < 2 {
				t.Fatalf("假模型只收到 %d 次请求，没看到工具结果：%q", len(provider.requests), provider.requests)
			}
			// 工具结果在第二次起的每次请求里（路径里的反斜杠在 JSON 里是转义过的，只比不含反斜杠的片段）。
			got := strings.Join(provider.requests[1:], " ")
			if runtime.GOOS != "windows" {
				for _, absent := range []string{"io=[utf-8]", "utf8=[1]", "curl_home=[" + dataDir} {
					if strings.Contains(got, absent) {
						t.Fatalf("非 Windows 平台不该注入 %q：%s", absent, got[len(got)-400:])
					}
				}
				return
			}
			for _, want := range []string{"io=[utf-8]", "utf8=[1]", "curl_home=["} {
				if !strings.Contains(got, want) {
					t.Fatalf("%s 的 shell 里没有 %q：%s", role.name, want, got[len(got)-400:])
				}
			}
			if !strings.Contains(got, toolHomeName) {
				t.Fatalf("%s 的 CURL_HOME 没有指向数据目录下的 %s：%s", role.name, toolHomeName, got[len(got)-400:])
			}
			// 写成字面量：平台生成的内容变了，这里要跟着红（不拿实现里的常量比自己）。
			if body, err := os.ReadFile(filepath.Join(dataDir, toolHomeName, ".curlrc")); err != nil || strings.TrimSpace(string(body)) != "ssl-revoke-best-effort" {
				t.Fatalf("%s: .curlrc = %q, %v", role.name, body, err)
			}
		})
	}
}

// 空值不算「已经设了」：平台上设了一个空的 PYTHONUTF8，仍然要补成 1。
func TestLocalToolEnvTreatsAnEmptyValueAsUnset(t *testing.T) {
	clearToolEnv(t)
	t.Setenv("PYTHONUTF8", "")
	if v, _ := envValue(localToolEnv("", "", t.TempDir(), true), "PYTHONUTF8"); v != "1" {
		t.Fatalf("PYTHONUTF8 = %q, want 1 (an empty value is not a setting)", v)
	}
}
