package traffic

import (
	"bytes"
	"log"
	"strings"
	"sync"
	"testing"
)

// syncBuffer 让测试能安全地在 record() 的日志写入后读回内容。
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestRecordFailureLogRedactsCredentialQuery 钉住 record() 失败分支的日志脱敏：
// 完整 URL 里的凭据型查询参数（token/session 等）不能原样落进日志——这一行经 stderr
// 进 artex-console.log、再被 logsink 写进 server_logs，等于明文留档。
// 触发方式：把索引库关掉，record() 在 Begin 处失败，走「开启事务」那条日志。
func TestRecordFailureLogRedactsCredentialQuery(t *testing.T) {
	tr, _ := openTraffic(t)

	var captured syncBuffer
	prevOut := log.Writer()
	log.SetOutput(&captured)
	t.Cleanup(func() { log.SetOutput(prevOut) })

	// 先把库关掉，让 record() 在 Begin 处失败。
	if err := tr.DB().Close(); err != nil {
		t.Fatalf("关闭索引库失败：%v", err)
	}
	tr.record(newFlow("api.example.com", "GET", "/v1/users?token=sekret-value&id=7", nil, []byte("{}")))

	out := captured.String()
	if out == "" {
		t.Fatalf("没有捕获到 record() 的失败日志")
	}
	if strings.Contains(out, "sekret-value") {
		t.Fatalf("失败日志里出现了凭据参数的明文值：\n%s", out)
	}
	if !strings.Contains(out, "token=%5BREDACTED%5D") {
		t.Fatalf("失败日志里的凭据参数没有被换成占位符（期望 token=%%5BREDACTED%%5D）：\n%s", out)
	}
	// 非凭据参数与路径必须原样保留，日志才认得出是哪次请求。
	if !strings.Contains(out, "/v1/users") || !strings.Contains(out, "id=7") {
		t.Fatalf("失败日志丢掉了路径或非凭据参数：\n%s", out)
	}
}
