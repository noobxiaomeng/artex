package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 控制面的小 JSON 接口必须有请求体上限：wsWrite 的 content 会被整体解码进内存，
// wsMkdir / 触发器接口同理。没有上限时一个超大正文就能把进程的内存放大到几倍。
// 这里直接打 handler（不经路由、不碰库），断言超限一律 413 且不落盘。
func TestWorkspaceWriteRejectsOversizedBody(t *testing.T) {
	work := t.TempDir()
	s := &Server{m: &Manager{dir: work}}
	// 512 MiB 的正文造不出来（也没必要）：把上限压到 1 KiB，只验「超限 → 413 且不落盘」。
	old := maxWorkspaceWriteBody
	maxWorkspaceWriteBody = 1024
	t.Cleanup(func() { maxWorkspaceWriteBody = old })

	huge := strings.Repeat("A", int(maxWorkspaceWriteBody)+512)
	body, err := json.Marshal(map[string]string{"path": "big.txt", "content": huge})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.wsWrite(w, httptest.NewRequest("POST", "/api/workspace/write", bytes.NewReader(body)))

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("超限正文应回 413，得到 %d：%s", w.Code, truncBody(w.Body.String()))
	}
	if _, err := os.Stat(filepath.Join(work, "big.txt")); err == nil {
		t.Fatal("超限正文不应落盘")
	}
}

// 上限内的正文照常写入。
func TestWorkspaceWriteAcceptsBodyUnderCap(t *testing.T) {
	work := t.TempDir()
	s := &Server{m: &Manager{dir: work}}

	body, _ := json.Marshal(map[string]string{"path": "ok.txt", "content": "hello"})
	w := httptest.NewRecorder()
	s.wsWrite(w, httptest.NewRequest("POST", "/api/workspace/write", bytes.NewReader(body)))

	if w.Code != http.StatusOK {
		t.Fatalf("正常正文应写入，得到 %d：%s", w.Code, truncBody(w.Body.String()))
	}
	raw, err := os.ReadFile(filepath.Join(work, "ok.txt"))
	if err != nil || string(raw) != "hello" {
		t.Fatalf("写入内容不对：%q err=%v", raw, err)
	}
}

// mkdir 用 64KiB 档：一个只有路径字段的请求，超限就是畸形调用。
func TestWorkspaceMkdirRejectsOversizedBody(t *testing.T) {
	work := t.TempDir()
	s := &Server{m: &Manager{dir: work}}

	padding := strings.Repeat("p", int(maxJSONBody)+1)
	body := []byte(`{"path":"` + padding + `"}`)
	w := httptest.NewRecorder()
	s.wsMkdir(w, httptest.NewRequest("POST", "/api/workspace/mkdir", bytes.NewReader(body)))

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("超限请求应回 413，得到 %d：%s", w.Code, truncBody(w.Body.String()))
	}
}

// decodeLimit 的错误分类：超限是 MaxBytesReader（映射 413），畸形 JSON 是别的（400）。
func TestDecodeLimitDistinguishesTooLarge(t *testing.T) {
	var v map[string]string
	w := httptest.NewRecorder()
	// 合法 JSON、只是比上限长：解码器会一路读到 MaxBytesReader 的上限并把它报出来。
	long := `{"k":"` + strings.Repeat("x", 100) + `"}`
	r := httptest.NewRequest("POST", "/", strings.NewReader(long))
	err := decodeLimit(w, r, &v, 10)
	if err == nil {
		t.Fatal("超限应返回错误")
	}
	var tooBig *http.MaxBytesError
	if !errors.As(err, &tooBig) {
		t.Fatalf("超限应是 *http.MaxBytesError，得到 %T：%v", err, err)
	}

	w2 := httptest.NewRecorder()
	err = decodeLimit(w2, httptest.NewRequest("POST", "/", strings.NewReader("{not json")), &v, maxJSONBody)
	if err == nil {
		t.Fatal("畸形 JSON 应返回错误")
	}
	if errors.As(err, &tooBig) {
		t.Fatal("畸形 JSON 不该被当成超限")
	}
}

func truncBody(s string) string {
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
