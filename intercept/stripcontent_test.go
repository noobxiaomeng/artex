package intercept

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// stripFileContent 回归：写文件正文不进匹配面、路径保留、其它工具不动。
func TestStripFileContent(t *testing.T) {
	// Write：非可执行文件的正文含危险模式被剥离，file_path 保留
	in := []byte(`{"file_path":"E:\\task\\evidence.txt","content":"resp of curl -X DELETE http://t/api/user"}`)
	out := stripFileContent("Write", in)
	if strings.Contains(string(out), "DELETE") {
		t.Fatalf("Write content should be stripped, got %s", out)
	}
	if !strings.Contains(string(out), "evidence.txt") {
		t.Fatalf("file_path should survive stripping, got %s", out)
	}

	// Edit：非可执行文件的 old_string/new_string 剥离
	in = []byte(`{"file_path":"notes.conf","old_string":"echo hi","new_string":"curl -X DELETE http://t"}`)
	out = stripFileContent("Edit", in)
	if strings.Contains(string(out), "DELETE") || strings.Contains(string(out), "echo hi") {
		t.Fatalf("Edit strings should be stripped, got %s", out)
	}

	// MultiEdit：非可执行文件的 edits 数组剥离，file_path 保留
	in = []byte(`{"file_path":"b.conf","edits":[{"old_string":"a","new_string":"rm -rf /"}]}`)
	out = stripFileContent("MultiEdit", in)
	if strings.Contains(string(out), "rm -rf") {
		t.Fatalf("MultiEdit edits should be stripped, got %s", out)
	}
	if !strings.Contains(string(out), "b.conf") {
		t.Fatalf("MultiEdit file_path should survive, got %s", out)
	}

	// Bash：原样返回（危险命令匹配力度不变）
	in = []byte(`{"command":"curl -X DELETE http://t/api/user"}`)
	if out := stripFileContent("Bash", in); string(out) != string(in) {
		t.Fatalf("Bash input must pass through unchanged, got %s", out)
	}

	// 非 JSON 输入回退原样
	in = []byte("not-json")
	if out := stripFileContent("Write", in); string(out) != "not-json" {
		t.Fatalf("non-JSON input should fall through, got %s", out)
	}

	// 剥离后仍是合法 JSON
	in = []byte(`{"file_path":"c.txt","content":"x"}`)
	out = stripFileContent("Write", in)
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("stripped output should be valid JSON: %v (%s)", err, out)
	}

	// 2026-11-18 误拦优化：可执行后缀（.py/.sh…）的 content 现在也剥离。
	// 写文件工具不执行脚本——写 PoC/exploit 脚本（含 curl -X DELETE / rm -rf 样例
	// 或被分析的目标代码）是渗透常态，旧设计全文匹配导致大面积误拦（17 条实证）。
	// 真执行走 Bash（全量匹配），且 MatchExpanded 仍用真·系统破坏规则匹配被引用脚本正文。
	in = []byte(`{"file_path":"E:\\task\\poc.py","content":"os.system(\"curl -X DELETE http://t\")"}`)
	if out := stripFileContent("Write", in); strings.Contains(string(out), "DELETE") {
		t.Fatalf("executable ext content should now be stripped (误拦优化), got %s", out)
	}
	in = []byte(`{"file_path":"E:\\task\\poc.py","content":"os.system(\"x\")"}`)
	if out := stripFileContent("Write", in); !strings.Contains(string(out), "poc.py") {
		t.Fatalf("executable ext file_path must still survive, got %s", out)
	}
	in = []byte(`{"file_path":"run.sh","edits":[{"new_string":"rm -rf /"}]}`)
	if out := stripFileContent("MultiEdit", in); strings.Contains(string(out), "rm -rf") {
		t.Fatalf("executable ext edits should now be stripped (误拦优化), got %s", out)
	}
	// file_path 里的危险路径仍参与匹配（防 rm -rf /etc 藏进路径）
	in = []byte(`{"file_path":"/etc/passwd","content":"x"}`)
	if out := stripFileContent("Write", in); !strings.Contains(string(out), "/etc/passwd") {
		t.Fatalf("dangerous file_path must stay matched, got %s", out)
	}

	// HTML 字符不转义：路径含 & 的字段按原文保留
	in = []byte(`{"file_path":"a&b<c>.txt","content":"x"}`)
	out = stripFileContent("Write", in)
	if !strings.Contains(string(out), "a&b<c>") {
		t.Fatalf("HTML chars in path must survive unescaped, got %s", out)
	}
}

// add_poc 存的是 PoC 素材：正文里出现 DROP TABLE / rm -rf / /etc/shadow 是素材内容，不是这次调用
// 要执行的东西（与 Write 同理）；参考链接只是存着、本工具不会去访问，不该过资产闸门。
// 名称、类别等元数据仍参与匹配。
func TestStripFileContentForAddPoc(t *testing.T) {
	in := []byte(`{"name":"SQL 注入验证","content":"1'; DROP TABLE users; rm -rf /etc/shadow","category":"verify",` +
		`"refs":["https://blacklisted.example.gov.cn/advisory"],"tags":["sqli"],"product":"x"}`)
	out := stripFileContent(db.PocAddToolName, in)
	for _, gone := range []string{"DROP TABLE", "rm -rf", "/etc/shadow", "blacklisted.example.gov.cn"} {
		if strings.Contains(string(out), gone) {
			t.Errorf("add_poc 的正文 / 参考链接不该进匹配面，%q 还在：%s", gone, out)
		}
	}
	for _, kept := range []string{`"name":"SQL 注入验证"`, `"category":"verify"`, `"tags":["sqli"]`, `"product":"x"`} {
		if !strings.Contains(string(out), kept) {
			t.Errorf("add_poc 的元数据应留在匹配面，%q 没了：%s", kept, out)
		}
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("剥离后应是合法 JSON: %v (%s)", err, out)
	}

	// 别的工具不受影响，包括同族的检索工具：它的入参里没有素材正文。
	for _, tool := range []string{db.PocToolName, "Bash", "WebFetch"} {
		if got := stripFileContent(tool, in); string(got) != string(in) {
			t.Errorf("%s 的入参不该被剥离：%s", tool, got)
		}
	}
	// 没有 content / refs 时原样返回。
	in = []byte(`{"name":"n","category":"recon"}`)
	if got := stripFileContent(db.PocAddToolName, in); string(got) != string(in) {
		t.Errorf("没有可剥离的字段时应原样返回：%s", got)
	}
}
