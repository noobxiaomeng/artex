package traffic

import (
	"strings"
	"sync"

	log "github.com/sirupsen/logrus"
)

// quietProxyErrors 让录制代理（go-mitmproxy）的日志读得下去：它把请求被取消（客户端先断开、代理这边还在取）
// 当意外错误打——level=error 外带整屏堆栈，一天能刷上千条。钩子把这类条目降成一行 warning：消息只留第一行、
// 去掉堆栈；别的错误原样不动。go-mitmproxy 用的是 logrus 的标准 logger，钩子挂在那上面，挂一次就够。
func quietProxyErrors() {
	quietProxyOnce.Do(func() { log.AddHook(demoteCanceledHook{}) })
}

var quietProxyOnce sync.Once

// demoteCanceledHook 只在 error 级别上挂：error 里带「context canceled」的降成 warning 并去掉堆栈。
type demoteCanceledHook struct{}

func (demoteCanceledHook) Levels() []log.Level { return []log.Level{log.ErrorLevel} }

func (demoteCanceledHook) Fire(entry *log.Entry) error {
	if !strings.Contains(entry.Message, "context canceled") {
		return nil
	}
	if cut := strings.Index(entry.Message, "\n"); cut >= 0 {
		entry.Message = entry.Message[:cut]
	}
	entry.Level = log.WarnLevel
	return nil
}
