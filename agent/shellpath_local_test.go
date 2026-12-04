package agent

import (
	"runtime"
	"strings"
	"testing"
)

// 本地补丁验证：中间产物规约里给出的路径必须是当前 shell 能打开的写法。
// Windows + Git Bash 下 filepath.Join 产出的反斜杠会被 bash 当作转义符吃掉，
// 所以 artifactSpec / workerArtifactSpec 都必须走 actool.ShellPath 转换。
func TestArtifactSpecPathIsShellSafe(t *testing.T) {
	dir := `E:\ARTEX\data\tasks\7\i12`
	got := artifactSpec(dir)
	if runtime.GOOS == "windows" && strings.Contains(got, `E:\ARTEX`) {
		t.Fatalf("artifactSpec must not hand backslash paths to bash: %s", got)
	}
	if !strings.Contains(got, "E:/ARTEX/data/tasks/7/i12") {
		t.Fatalf("artifactSpec should carry the forward-slash path, got: %s", got)
	}
	if w := workerArtifactSpec(dir); !strings.Contains(w, "E:/ARTEX/data/tasks/7/i12") {
		t.Fatalf("workerArtifactSpec should carry the forward-slash path, got: %s", w)
	}
}
