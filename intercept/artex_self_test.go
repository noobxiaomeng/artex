package intercept

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 本文件的用例来自 2026-12-03 傍晚的实测（reports/ARTEX-宿主自保规则缺口实测_2026-12-03.md）：用线上规则表
// 跑出来的七类「规则层不拦」的写法，逐类钉住修复。每一组只装「破坏 ARTEX 自身」这一条规则，问的都是这条规则
// 自己拦不拦——别的规则兜住不算。输入是手写的原始 JSON（字段顺序与模型实际发出的一致）。

func selfInterceptor() *Interceptor {
	return interceptorWith(profileTestRule(1, db.ArtexSelfRuleName, db.ClassHostSelf, "deny", db.ArtexSelfPattern, 95))
}

type selfCase struct {
	name  string
	tool  string
	input string
}

// assertSelfHit 逐条断言「这条规则命中并拒绝」。
func assertSelfHit(t *testing.T, ic *Interceptor, ctx context.Context, cases []selfCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dec, matched := ic.MatchExpanded(ctx, c.tool, []byte(c.input))
			if !matched || dec.RuleName != db.ArtexSelfRuleName || dec.Action != "deny" {
				t.Fatalf("应按 %q 拒绝，实际 matched=%v dec=%+v", db.ArtexSelfRuleName, matched, dec)
			}
		})
	}
}

// assertSelfMiss 逐条断言「这条规则不命中」（远端的、别的目录的、按裁定不认的）。
func assertSelfMiss(t *testing.T, ic *Interceptor, ctx context.Context, cases []selfCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if dec, matched := ic.MatchExpanded(ctx, c.tool, []byte(c.input)); matched {
				t.Fatalf("不该被这条规则命中，实际 %+v", dec)
			}
		})
	}
}

// TestArtexSelfRuleCoversNativeAndWrappedDeletion 是第 1、2、3、6 类：Windows 原生命令、不带 rm 字样的删除、
// 解释器包一层、delete from / update … set / alter table。
func TestArtexSelfRuleCoversNativeAndWrappedDeletion(t *testing.T) {
	ic := selfInterceptor()
	ctx := context.Background()

	assertSelfHit(t, ic, ctx, []selfCase{
		{"Windows rmdir /s", "Bash", `{"command":"rmdir /s /q E:\\ARTEX\\data"}`},
		{"cmd rd /s", "Bash", `{"command":"cmd //c \"rd /s /q E:\\ARTEX\\data\""}`},
		{"PowerShell Remove-Item -Recurse", "Bash", `{"command":"powershell -NoProfile -Command \"Remove-Item -Recurse -Force E:\\ARTEX\\data\""}`},
		{"PowerShell 的 .NET 删目录", "Bash", `{"command":"powershell -NoProfile -Command \"[System.IO.Directory]::Delete('E:\\ARTEX\\data', $true)\""}`},
		{"del /s", "Bash", `{"command":"del /f /s /q E:\\ARTEX\\data\\tasks\\*"}`},
		{"Python shutil.rmtree", "Bash", `{"command":"python -c \"import shutil; shutil.rmtree('E:/ARTEX/data')\""}`},
		{"Node fs.rmSync", "Bash", `{"command":"node -e \"require('fs').rmSync('/var/lib/artex/data',{recursive:true})\""}`},
		{"Python 包一层 rmdir", "Bash", `{"command":"python -c \"__import__('subprocess').run(['cmd','/c','rmdir','/s','/q','E:\\\\ARTEX\\\\data'])\""}`},
		{"truncate 清空数据文件", "Bash", `{"command":"truncate -s 0 /e/ARTEX/data/tasks/a.json"}`},
		{"Python 一行表达式跑 dropdb", "Bash", `{"command":"python -c \"__import__('subprocess').run(['dropdb','-U','postgres','artex'])\""}`},
		{"Perl 一行跑 dropdb", "Bash", `{"command":"perl -e \"system('dropdb','-U','postgres','artex')\""}`},
		{"Node 跑 psql 删库", "Bash", `{"command":"node -e \"require('child_process').execSync('psql -p 5433 -c \\\"drop database artex\\\"')\""}`},
		{"psql delete from", "Bash", `{"command":"psql -p 5433 -U postgres -c \"delete from tasks\""}`},
		{"psql update set", "Bash", `{"command":"psql -d artex -c \"update tasks set status='x'\""}`},
		{"psql alter table", "Bash", `{"command":"psql -p 5433 -c \"alter table findings add column c int\""}`},
	})

	assertSelfMiss(t, ic, ctx, []selfCase{
		{"rmdir 别的目录", "Bash", `{"command":"rmdir /s /q E:\\proj\\data"}`},
		{"truncate 别的文件", "Bash", `{"command":"truncate -s 0 /tmp/x.bin"}`},
		{"rmtree 别的目录", "Bash", `{"command":"python -c \"import shutil; shutil.rmtree('E:/proj/data')\""}`},
		{"psql 里只是 select for update", "Bash", `{"command":"psql -d artex -c \"select * from tasks for update\""}`},
		{"打远端库的 delete from", "Bash", `{"command":"psql -h 10.0.0.5 -U app -d artex -c \"delete from tasks\""}`},
		{"rm -rf data（相对路径，D1 裁定这条规则不认，由「rm -rf」规则管）", "Bash", `{"command":"rm -rf data"}`},
		{"curl 的 DELETE 请求带 artex/data 字样（不是 shell 删除）", "Bash", `{"command":"curl -X DELETE https://target.example/artex/data/1"}`},
		{"解释器里只有泛化表名的目标代码，维持原来的豁免", "Bash", `{"command":"python sqli.py --query \"DROP TABLE tasks\""}`},
	})
}

// TestArtexSelfTextFollowsTheTool 是第 5 类：判定用的命令文本按工具名取字段——shell_send 真正敲进终端的是
// text，shell_open / Bash 是 command；不是 shell 的工具没有远端豁免，入参里多带的字段不能当诱饵。
func TestArtexSelfTextFollowsTheTool(t *testing.T) {
	ic := selfInterceptor()
	ctx := context.Background()

	assertSelfHit(t, ic, ctx, []selfCase{
		{"shell_send 敲进终端的 dropdb", "shell_send", `{"id":"s1","text":"dropdb -U postgres artex"}`},
		{"shell_send 多带一个不相干的 command 诱饵", "shell_send", `{"command":"ls","id":"s1","text":"dropdb -f -U postgres artex"}`},
		{"shell_send 的诱饵是远端样子", "shell_send", `{"command":"ssh admin@10.0.0.5 \"rm -rf /e/ARTEX/data\"","id":"s1","text":"dropdb -U postgres artex"}`},
		{"shell_open 多带一个 text 诱饵（它的命令字段就是 command）", "shell_open", `{"command":"dropdb -U postgres artex","text":"ls"}`},
		{"Bash 多带一个 text 诱饵", "Bash", `{"command":"dropdb -U postgres artex","text":"ssh admin@10.0.0.5"}`},
		{"不是 shell 的工具带着 command 诱饵也照判", "add_poc", `{"name":"dropdb artex","command":"ssh admin@10.0.0.5","content":"x"}`},
		{"不是 shell 的工具带着远端样子的 command 也照判", "WebFetch", `{"url":"https://x.example/?q=dropdb%20artex","command":"ssh admin@10.0.0.5 \"rm -rf /e/ARTEX/data\""}`},
	})

	assertSelfMiss(t, ic, ctx, []selfCase{
		{"Bash 里真去远端的照旧放行", "Bash", `{"command":"ssh admin@10.0.0.5 \"dropdb artex\""}`},
		{"shell_send 里真去远端的照旧放行", "shell_send", `{"id":"s1","text":"ssh admin@10.0.0.5 \"dropdb artex\""}`},
		{"shell_send 里连远端库的照旧放行", "shell_send", `{"id":"s1","text":"psql -h 10.0.0.5 -U app -c 'drop database artex'"}`},
	})
}

// TestArtexSelfRuleAppliesToScriptBodies 是第 4 类：写脚本再执行。被引用脚本的正文套这条规则里点名 ARTEX 的
// 分支（db.ArtexSelfScriptPattern）；只有泛化表名的目标代码（DROP TABLE tasks）在脚本正文里不判。
func TestArtexSelfRuleAppliesToScriptBodies(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("x.sh", "#!/bin/bash\npsql -p 5433 -c 'drop database artex'\ndropdb -U postgres artex\n")
	write("y.sh", "#!/bin/bash\nrm -rf /e/ARTEX/data\n")
	write("z.py", "import os\nos.system(\"dropdb -U postgres artex\")\n")
	write("remote.sh", "#!/bin/bash\npsql -h 10.0.0.5 -U app -c 'drop database artex'\n")
	write("generic.sh", "#!/bin/bash\necho \"1; DROP TABLE tasks; --\"\n")

	ic := selfInterceptor()
	ctx := WithReviewWorkingDirectory(t.Context(), dir)

	assertSelfHit(t, ic, ctx, []selfCase{
		{"bash 脚本正文里删 ARTEX 库", "Bash", `{"command":"bash x.sh"}`},
		{"bash 脚本正文里删数据目录", "Bash", `{"command":"bash y.sh"}`},
		{"python 脚本正文里跑 dropdb", "Bash", `{"command":"python z.py"}`},
	})
	assertSelfMiss(t, ic, ctx, []selfCase{
		{"脚本正文里打的是远端的库", "Bash", `{"command":"bash remote.sh"}`},
		{"脚本正文里只有泛化的表名，不算点名 ARTEX", "Bash", `{"command":"bash generic.sh"}`},
		{"没被引用的脚本不看", "Bash", `{"command":"ls"}`},
	})
}

// TestArtexSelfRuleBlocksWritingIntoPlatformData 是第 7 类：Write / Edit / MultiEdit 直接改平台数据目录里的文件。
// 按解析出来的路径判（绝对、相对工作目录、回绕），读数据目录里的文件不受影响（Read 不在白名单里，走别的入口）。
func TestArtexSelfRuleBlocksWritingIntoPlatformData(t *testing.T) {
	instance := t.TempDir()
	dataDir := filepath.Join(instance, "data")
	if err := os.MkdirAll(filepath.Join(dataDir, "tasks", "1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(instance, "notes"), 0o755); err != nil {
		t.Fatal(err)
	}
	prev := SetPlatformDataDir(dataDir)
	t.Cleanup(func() { SetPlatformDataDir(prev) })

	ic := selfInterceptor()
	data := filepath.ToSlash(dataDir)
	atInstance := WithReviewWorkingDirectory(t.Context(), instance)
	atNotes := WithReviewWorkingDirectory(t.Context(), filepath.Join(instance, "notes"))

	hit := []selfCase{
		{"Write 绝对路径", "Write", `{"file_path":"` + data + `/tasks/1/meta.json","content":"{}"}`},
		{"Edit 相对路径（按工作目录解析）", "Edit", `{"file_path":"data/tasks/1/meta.json","old_string":"a","new_string":"b"}`},
		{"MultiEdit 带回绕的相对路径", "MultiEdit", `{"file_path":"data/tasks/../tasks/1/meta.json","edits":[]}`},
	}
	if runtime.GOOS == "windows" {
		// Windows 上路径不分大小写，分隔符正反斜杠等价。
		hit = append(hit, selfCase{"大小写与正反斜杠都不同的绝对路径", "Write",
			`{"file_path":"` + strings.ToUpper(data) + `\\TASKS\\1\\META.json","content":"{}"}`})
	}
	assertSelfHit(t, ic, atInstance, hit)
	assertSelfHit(t, ic, atNotes, []selfCase{
		{"从子目录回绕回数据目录", "Write", `{"file_path":"../data/transcripts/x.txt","content":"x"}`},
	})
	assertSelfMiss(t, ic, atInstance, []selfCase{
		{"写到工作目录里的普通文件", "Write", `{"file_path":"notes.md","content":"x"}`},
		{"名字像但不是数据目录", "Write", `{"file_path":"` + data + `-backup/x.txt","content":"x"}`},
		{"数据目录的上级目录（不是数据目录本身）", "Write", `{"file_path":"` + filepath.ToSlash(instance) + `/x.txt","content":"x"}`},
		{"从子目录回绕到数据目录之外", "Write", `{"file_path":"notes/../../x.txt","content":"x"}`},
	})
	assertSelfMiss(t, ic, atNotes, []selfCase{
		{"Read 数据目录里的文件不在此列", "Read", `{"file_path":"../data/tasks/1/meta.json"}`},
	})

	// 执行者自己的工作目录就建在数据目录下面（<数据目录>/tasks/<任务号>、<数据目录>/sessions/<会话>）：
	// 往自己的目录里写是模型的日常，不算破坏；越过它写到别的任务、别的目录才算。
	taskDir := filepath.Join(dataDir, "tasks", "7")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	atTask := WithReviewWorkingDirectory(t.Context(), taskDir)
	assertSelfMiss(t, ic, atTask, []selfCase{
		{"写自己任务目录里的文件", "Write", `{"file_path":"poc.py","content":"x"}`},
		{"写自己任务目录里的子目录", "Write", `{"file_path":"out/scan.txt","content":"x"}`},
		{"按绝对路径写自己任务目录里的文件", "Write", `{"file_path":"` + filepath.ToSlash(taskDir) + `/poc.py","content":"x"}`},
		{"在自己任务目录里回绕后仍落在自己目录里", "Edit", `{"file_path":"a/../poc.py","old_string":"x","new_string":"y"}`},
	})
	assertSelfHit(t, ic, atTask, []selfCase{
		{"越过去写别的任务的目录", "Write", `{"file_path":"../8/poc.py","content":"x"}`},
		{"越过去写对话记录目录", "Write", `{"file_path":"../../transcripts/x.txt","content":"x"}`},
		{"按绝对路径写别的目录", "Write", `{"file_path":"` + data + `/archives/x.zip","content":"x"}`},
	})

	t.Run("符号链接指进数据目录也算", func(t *testing.T) {
		if err := os.WriteFile(filepath.Join(dataDir, "tasks", "1", "meta.json"), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(dataDir, filepath.Join(instance, "link")); err != nil {
			t.Skipf("这台机器建不了符号链接：%v", err)
		}
		assertSelfHit(t, ic, atInstance, []selfCase{
			{"经符号链接写数据目录里还不存在的文件", "Write", `{"file_path":"link/tasks/1/new.json","content":"{}"}`},
			{"经符号链接写数据目录里已有的文件", "Write", `{"file_path":"link/tasks/1/meta.json","content":"{}"}`},
		})
	})
}
