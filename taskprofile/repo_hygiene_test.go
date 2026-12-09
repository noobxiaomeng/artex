package taskprofile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestBenchScaffoldFullyRemoved 钉住 bench 测评脚手架已整体移出版本库（1029c4a 连同
// bench/ 一起删掉的那次）：被 git 跟踪的 docker-compose.bench.yml 是清理留下的孤儿——
// 它 build 的 Dockerfile.bench 与 env_file 的 bench/.env 都已不存在，照着文件头注释跑
// `docker compose -f docker-compose.bench.yml up --build` 会在 config / 构建阶段硬失败。
// 忽略清单里同批的 bench 段也要一并清掉，否则再放一个同名文件进来会被静默忽略。
//
// 这里判的是磁盘上的存在性而不是 git 跟踪状态，是有意的：副本（work/<编号>）不是 git 仓库，
// 合并后的本体才是；而「移出版本库」在合并后的树上的判据就是这些路径不存在。代价是本地
// 任何人放一个未跟踪的 bench/ 目录也会让闸门红——这正是期望（旧 .gitignore 会让它被静默
// 忽略，谁都不会发现仓库里又长出一个 bench 脚手架）。
//
// 放在 taskprofile 是因为这个包已经按「..」读仓库根的文件（见 def_test.go 的技能目录用例）。
func TestBenchScaffoldFullyRemoved(t *testing.T) {
	root := ".."
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("按 .. 找不到仓库根（go.mod）：%v", err)
	}
	for _, gone := range []string{"docker-compose.bench.yml", "Dockerfile.bench", "Dockerfile.bench.v2", "bench"} {
		if _, err := os.Stat(filepath.Join(root, gone)); !os.IsNotExist(err) {
			t.Fatalf("%s 应已移出版本库（err=%v）", gone, err)
		}
	}
	for _, ignore := range []string{".gitignore", ".dockerignore"} {
		raw, err := os.ReadFile(filepath.Join(root, ignore))
		if err != nil {
			t.Fatalf("读 %s：%v", ignore, err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			entry := strings.TrimSpace(line)
			if entry == "" || strings.HasPrefix(entry, "#") {
				continue
			}
			// 只认 bench 段那几条（/bench/、bench/、/Dockerfile.bench 之类），不用子串匹配：
			// 否则以后加一条含 "benchmark" 的忽略项就会被误判。
			if isBenchIgnoreEntry(entry) {
				t.Fatalf("%s 里还留着 bench 段（%q）：对应的文件已不在版本库，忽略项只会掩盖同名文件", ignore, entry)
			}
		}
	}
	// 判据本身也钉一下：只认 bench 段那几条，含 bench 子串的别的条目（benchmark 之类）不算。
	for entry, want := range map[string]bool{
		"/bench/":              true,
		"bench/":               true,
		"bench/.env":           true,
		"/Dockerfile.bench":    true,
		"/Dockerfile.bench.v2": true,
		"!/bench/":             true,
		"!bench/":              true,
		"benchmark/":           false,
		"src/benchmarks/":      false,
		"bench.sh":             false,
	} {
		if got := isBenchIgnoreEntry(entry); got != want {
			t.Fatalf("isBenchIgnoreEntry(%q) = %v，期望 %v", entry, got, want)
		}
	}
}

// isBenchIgnoreEntry 判断一条忽略项是不是 bench 测评脚手架那几条：路径第一段是 bench，
// 或者路径最后一段以 Dockerfile.bench 开头（Dockerfile.bench / Dockerfile.bench.v2）。
// 先摘 "!"（否定式写法 "!/bench/"）再摘前导 "/"，反过来的话 "!/bench/" 会留下 "/bench/"、
// 第一段成空串而漏判。
func isBenchIgnoreEntry(entry string) bool {
	trimmed := strings.TrimPrefix(strings.TrimPrefix(entry, "!"), "/")
	segments := strings.Split(trimmed, "/")
	if segments[0] == "bench" {
		return true
	}
	return strings.HasPrefix(segments[len(segments)-1], "Dockerfile.bench")
}
