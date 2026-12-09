package selfupdate

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
	"time"
)

// TestStartShStopsOnSignalDuringBackoff 钉住 start.sh 守护循环的两处停止语义：
//
//   - 崩溃退避的 sleep 窗口里收到 SIGTERM，trap 必须立即执行（可中断的 sleep），
//     不能等前台 sleep 跑完；
//   - 停止之后循环顶不能再拉起 artex（新进程收不到信号，等于永远停不下来）。
//
// 判据：发 SIGTERM 之后 artex 的启动次数不再增加，且脚本很快退出。
// 无 bash（本机 Windows 以外也可能没有）时跳过。
func TestStartShStopsOnSignalDuringBackoff(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	src, err := os.ReadFile(filepath.Join("..", "start.sh"))
	if err != nil {
		t.Fatalf("读 start.sh: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "start.sh"), src, 0o755); err != nil {
		t.Fatal(err)
	}
	// 假 artex：每次启动把 count 加一并立刻崩溃（退出码 1 → 走退避重启分支）。
	fake := "#!/bin/sh\nn=$(cat ./count 2>/dev/null || echo 0)\nn=$((n+1))\necho $n > ./count\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "artex"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}

	driver := `
set -u
cd "$1"
sh ./start.sh > out.log 2>&1 &
pid=$!
	i=0
	while [ "$i" -lt 400 ]; do
		n=$(cat count 2>/dev/null || echo 0)
		# 等到第 4 次启动：此时退避窗口是 8s（1→2→4→8），窗口够长，
		# 前台 sleep 与可中断 sleep 的差别才在 5s 判据里显出来。
		[ "$n" -ge 4 ] && break
		sleep 0.1
		i=$((i+1))
	done
before=$(cat count 2>/dev/null || echo 0)
start=$(date +%s)
kill -TERM "$pid" 2>/dev/null
wait "$pid" 2>/dev/null
code=$?
elapsed=$(( $(date +%s) - start ))
after=$(cat count 2>/dev/null || echo 0)
echo "RESULT before=$before after=$after elapsed=$elapsed code=$code"
`
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bash, "-c", driver, "driver", dir).CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("驱动脚本超时（start.sh 没能在停止信号后退出）：%s", out)
	}
	if err != nil {
		t.Fatalf("驱动脚本失败：%v\n%s", err, out)
	}
	m := regexp.MustCompile(`RESULT before=(\d+) after=(\d+) elapsed=(\d+) code=(\d+)`).FindStringSubmatch(string(out))
	if m == nil {
		t.Fatalf("驱动脚本没有输出结果行：%s", out)
	}
	before, _ := strconv.Atoi(m[1])
	after, _ := strconv.Atoi(m[2])
	elapsed, _ := strconv.Atoi(m[3])
	if after != before {
		t.Fatalf("停止信号之后不该再拉起 artex：before=%d after=%d（输出：%s）", before, after, out)
	}
	if elapsed > 5 {
		t.Fatalf("退避 sleep 期间收到 SIGTERM 应立即停止，实际用了 %ds（输出：%s）", elapsed, out)
	}
}
