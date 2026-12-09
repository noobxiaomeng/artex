package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// legacyTestServer is a minimal legacy SSE MCP server. The /sse handler streams
// messages from the messages channel and returns (closing the connection) when
// killStream is closed or the request context ends. /message answers 202 and,
// for methods in replyTo, pushes a response onto the stream; everything else is
// left unanswered so a caller blocks until its own ctx expires. A method in
// killOn is answered with 202 and then kills the stream without replying —
// "accepted, then the stream died before the answer arrived".
type legacyTestServer struct {
	srv        *httptest.Server
	messages   chan []byte
	killStream chan struct{}
	killOnce   *sync.Once
	replyTo    map[string]bool
	killOn     map[string]bool
}

func newLegacyTestServer(t *testing.T, replyTo ...string) *legacyTestServer {
	t.Helper()
	ts := &legacyTestServer{
		messages:   make(chan []byte, 16),
		killStream: make(chan struct{}),
		killOnce:   &sync.Once{},
		replyTo:    map[string]bool{},
		killOn:     map[string]bool{},
	}
	for _, m := range replyTo {
		ts.replyTo[m] = true
	}
	var mu sync.Mutex
	ts.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "event: endpoint\ndata: http://%s/message\n\n", r.Host)
			w.(http.Flusher).Flush()
			for {
				select {
				case payload := <-ts.messages:
					fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
					w.(http.Flusher).Flush()
				case <-ts.killStream:
					return
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			var req rpcRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.WriteHeader(http.StatusAccepted)
			if ts.killOn[req.Method] {
				ts.killOnce.Do(func() { close(ts.killStream) })
				return
			}
			if req.ID == 0 || !ts.replyTo[req.Method] {
				return
			}
			result := map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{}, "serverInfo": map[string]any{"name": "t", "version": "1"}}
			res, _ := json.Marshal(result)
			payload, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: res})
			mu.Lock()
			ts.messages <- payload
			mu.Unlock()
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.srv.Close)
	return ts
}

// TestLegacySSEStreamDeathFailsEveryCallerPromptly pins the fix for the
// one-shot streamErr channel: after the SSE stream dies, the first call used to
// consume the buffered error and fail fast, but every later call saw an empty
// channel and waited for its own ctx to expire (reporting a timeout instead of
// "stream closed"). With streamDone observed in the select, every caller fails
// immediately, and the sticky error text survives.
func TestLegacySSEStreamDeathFailsEveryCallerPromptly(t *testing.T) {
	ts := newLegacyTestServer(t, "initialize")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", ts.srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatalf("NewSSE: %v", err)
	}
	defer c.Close()

	// Kill the stream and wait for the reader goroutine to notice.
	close(ts.killStream)
	select {
	case <-c.streamDone:
	case <-time.After(3 * time.Second):
		t.Fatal("readLegacySSE did not observe the closed stream")
	}
	// Now take the message endpoint away too: a call must fail on the dead stream
	// without posting, so its error names the stream instead of a connection error.
	ts.srv.Close()

	// Every subsequent call must fail fast, not wait for the 5s ctx, and must say
	// the stream is gone — the reader's recorded cause is sticky, so no waiter
	// reports a timeout or a bare connection error instead.
	for i := 0; i < 3; i++ {
		start := time.Now()
		_, err := c.Call(ctx, "tools/call", map[string]any{"name": "x"})
		elapsed := time.Since(start)
		if err == nil {
			t.Fatalf("call %d: expected an error after the stream closed", i)
		}
		if elapsed > time.Second {
			t.Fatalf("call %d took %v — it waited for ctx instead of failing on the closed stream", i, elapsed)
		}
		if !strings.Contains(err.Error(), "mcp sse stream") {
			t.Fatalf("call %d error %q does not report the dead stream", i, err)
		}
		// The reader's own cause (EOF from the closed connection) is sticky: it must
		// survive past the first waiter instead of degrading to a generic message.
		if !strings.Contains(err.Error(), "EOF") {
			t.Fatalf("call %d error %q lost the reader's recorded cause", i, err)
		}
	}
}

// TestLegacySSEStreamDiesAfterPost pins the select's own streamDone branch: the
// stream can die after the POST was accepted (202) but before the JSON-RPC answer
// arrives. The pre-POST check cannot see that yet, so only observing streamDone
// in the select turns it into an immediate "stream closed" instead of a wait
// until the caller's ctx expires.
func TestLegacySSEStreamDiesAfterPost(t *testing.T) {
	ts := newLegacyTestServer(t, "initialize")
	ts.killOn["tools/call"] = true // 202, then the stream closes without an answer

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", ts.srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatalf("NewSSE: %v", err)
	}
	defer c.Close()

	start := time.Now()
	_, err = c.Call(ctx, "tools/call", map[string]any{"name": "x"})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected an error after the stream died post-accept")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("call took %v — the select waited for ctx instead of failing on the closed stream", elapsed)
	}
	if !strings.Contains(err.Error(), "mcp sse stream") {
		t.Fatalf("error %q does not report the dead stream", err)
	}
}

// TestLegacySSELockHonorsContext pins that a caller blocked on the legacy
// round-trip lock observes its own deadline: a short-ctx call must not sit
// behind a long-ctx call past its deadline.
func TestLegacySSELockHonorsContext(t *testing.T) {
	// Only initialize is answered; the tool call never gets a response, so the
	// first caller holds the lock until its ctx ends.
	ts := newLegacyTestServer(t, "initialize")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", ts.srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatalf("NewSSE: %v", err)
	}
	defer c.Close()

	longCtx, longCancel := context.WithCancel(ctx)
	defer longCancel()
	holderDone := make(chan struct{})
	go func() {
		defer close(holderDone)
		_, _ = c.Call(longCtx, "tools/call", map[string]any{"name": "hold"})
	}()
	// Give the holder time to take the lock.
	time.Sleep(100 * time.Millisecond)

	shortCtx, shortCancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer shortCancel()
	start := time.Now()
	_, err = c.Call(shortCtx, "tools/call", map[string]any{"name": "short"})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("short-ctx call should have failed")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("short-ctx call took %v — it blocked on the lock past its deadline", elapsed)
	}

	longCancel()
	select {
	case <-holderDone:
	case <-time.After(3 * time.Second):
		t.Fatal("holder call did not return after cancel")
	}
}
