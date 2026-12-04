package main

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestShutdownContextPreservesNamedCause(t *testing.T) {
	signalCtx, signalCancel := context.WithCancel(context.Background())
	ctx, shutdown := shutdownContext(signalCtx)
	defer shutdown(nil)
	signalCancel()
	<-ctx.Done()
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "shutdown" {
		t.Fatalf("code=%q ok=%v, want shutdown", code, ok)
	}
}

// 路线 1.1：控制台默认只监听本机。要放到局域网里必须显式 -addr :8787。
func TestDefaultListenAddrIsLoopback(t *testing.T) {
	if defaultListenAddr != "127.0.0.1:8787" {
		t.Fatalf("默认监听地址是 %q，改回去会让控制台默认对所有网卡开放", defaultListenAddr)
	}
}
