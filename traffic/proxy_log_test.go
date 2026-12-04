package traffic

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
)

// TestProxyLogDemotesContextCanceled：go-mitmproxy 把「context canceled」当意外错误打——level=error 外加整屏堆栈；
// 客户端先断开时代理这边的请求被取消是常事，一天能刷上千条。装上钩子之后这类条目降成一行 warning（去掉堆栈），
// 别的错误原样不动。
func TestProxyLogDemotesContextCanceled(t *testing.T) {
	std := log.StandardLogger()
	var buf bytes.Buffer
	oldOut, oldLevel := std.Out, std.Level
	std.Out, std.Level = &buf, log.DebugLevel
	t.Cleanup(func() { std.Out, std.Level = oldOut, oldLevel })

	quietProxyErrors()
	quietProxyErrors() // 挂两次也不该把条目打两遍
	buf.Reset()
	log.WithFields(log.Fields{"id": "f1"}).Errorf("%v\n%s",
		errors.New(`Get "https://example.test/": context canceled`), "goroutine 286 [running]:\nruntime/debug.Stack()")
	canceled := buf.String()
	if !strings.Contains(canceled, "level=warning") || strings.Contains(canceled, "goroutine") ||
		!strings.Contains(canceled, "context canceled") || strings.Count(canceled, "context canceled") != 1 {
		t.Fatalf("context canceled 应降成一行 warning、不带堆栈、只打一遍：%q", canceled)
	}

	buf.Reset()
	log.Errorf("boom: %v\n%s", errors.New("tls: bad certificate"), "goroutine 1 [running]:\nmain.main()")
	other := buf.String()
	if !strings.Contains(other, "level=error") || !strings.Contains(other, "goroutine") {
		t.Fatalf("别的错误应原样保留：%q", other)
	}
}
