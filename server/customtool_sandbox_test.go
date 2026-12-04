package server

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestExecPythonGoesThroughExecWrap：script 类自定义工具的 Python 是服务端直接起的，不经 SDK 的 Bash 钩子；
// 执行者沙箱（Linux）要靠 execPython 把 argv 交给 agent.WrapExecArgv 才关得进去。这里把包装换成记录器：
// 它拿到的应是任务目录与原来的 [解释器, 脚本]，它返回的 argv 才是真正被执行的那一条。
func TestExecPythonGoesThroughExecWrap(t *testing.T) {
	interp := detectPython()
	if interp == "" {
		t.Skip("python unavailable")
	}
	orig := wrapExecArgv
	var gotDir string
	var gotArgv []string
	wrapExecArgv = func(workDir string, argv []string) []string {
		gotDir, gotArgv = workDir, argv
		// 换一条照样能跑的：同一个解释器，不读脚本，只报自己拿到了什么。
		return append([]string{argv[0], "-c", "import sys; print('WRAPPED', sys.argv[1:])"}, argv[1:]...)
	}
	t.Cleanup(func() { wrapExecArgv = orig })

	work := t.TempDir()
	out, err := execPython(context.Background(), interp, "test", "print('SCRIPT RAN')", nil, work, nil, 10*time.Second)
	if err != nil {
		t.Fatalf("execPython error: %v", err)
	}
	if gotDir != work {
		t.Fatalf("包装应拿到任务目录：%q", gotDir)
	}
	if len(gotArgv) != 2 || gotArgv[0] != interp || filepath.Dir(gotArgv[1]) != filepath.Join(work, ".tools") || !strings.HasSuffix(gotArgv[1], ".py") {
		t.Fatalf("包装应拿到 [解释器, 脚本]：%q", gotArgv)
	}
	if !strings.Contains(out, "WRAPPED") || strings.Contains(out, "SCRIPT RAN") {
		t.Fatalf("执行的应是包装返回的 argv：\n%s", out)
	}
}
