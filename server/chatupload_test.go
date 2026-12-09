package server

import (
	"strings"
	"testing"
)

// TestComposeAgentMessageRejectsPathTraversal 钉住「附件路径不校验就拼进给模型的消息」。
// 用户上传的附件路径可能含 `../`、绝对路径、卷名——直接 filepath.Join 会把它们
// 原样拼进给模型的消息，让模型读到任务目录以外的文件。
func TestComposeAgentMessageRejectsPathTraversal(t *testing.T) {
	baseDir := `E:\ARTEX\data\tasks\19\i3`
	cases := []struct {
		name, path    string
		shouldContain bool
	}{
		{"正常文件名", "report.pdf", true},
		{"子目录", "uploads/report.pdf", true},
		{"上级目录", "../secrets.txt", false},
		{"多级上级", "../../../etc/passwd", false},
		{"绝对路径 Unix", "/etc/passwd", false},
		{"绝对路径 Windows", `C:\Windows\System32\config\sam`, false},
		{"当前目录", "./report.pdf", true},
		{"只有点", ".", false},
		{"只有双点", "..", false},
		{"反斜杠上级", `..\secrets.txt`, false},
		{"混合斜杠", `../..\secrets.txt`, false},
		{"UNC", `\\server\share\secrets.txt`, false},
		{"盘符相对路径", `C:secrets.txt`, false},
		{"中间上级", `uploads/../secrets.txt`, false},
		{"连续分隔后上级", `uploads//../secrets.txt`, false},
		{"空段与当前目录", `./uploads/./report.pdf`, true},
		{"目录而非文件", `uploads/`, false},
		{"重复当前目录前缀", `././report.pdf`, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			atts := []chatAttachment{{Path: c.path, Size: 100}}
			msg := composeAgentMessage("user message", atts, baseDir)
			// 如果路径含 .. 或绝对路径，消息里不应出现 baseDir 之外的路径。
			if !c.shouldContain {
				// 这条附件应被跳过（不出现在消息里），或被改写成安全形态。
				if strings.Contains(msg, "secrets.txt") || strings.Contains(msg, "passwd") || strings.Contains(msg, "sam") {
					t.Errorf("路径 %q 被拼进消息（含危险内容）：%q", c.path, msg)
				}
			} else {
				if !strings.Contains(msg, "report.pdf") {
					t.Errorf("正常路径 %q 没有出现在消息里：%q", c.path, msg)
				}
			}
		})
	}
}

func TestSafeAttachmentPathNormalizesOnlySafeRelativePaths(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{name: "普通文件", in: "report.pdf", want: "report.pdf"},
		{name: "子目录", in: "uploads/report.pdf", want: "uploads/report.pdf"},
		{name: "当前目录", in: "./report.pdf", want: "report.pdf"},
		{name: "清理当前目录", in: "./uploads/./report.pdf", want: "uploads/report.pdf"},
		{name: "空路径", in: " ", want: ""},
		{name: "上级", in: "uploads/../secret", want: ""},
		{name: "绝对路径", in: "/etc/passwd", want: ""},
		{name: "卷名", in: `C:\secret`, want: ""},
		{name: "目录", in: "uploads/", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := safeAttachmentPath(tc.in); got != tc.want {
				t.Fatalf("safeAttachmentPath(%q)=%q，期望 %q", tc.in, got, tc.want)
			}
		})
	}
}
