package evidence

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// setRespHead 改写一条已种下的流量的响应头（seedExchange 只会写固定的一种）。
func setRespHead(t *testing.T, s *Store, id, head string) {
	t.Helper()
	if _, err := s.Traffic.DB().Exec(`UPDATE exchange_bodies SET resp_head=? WHERE id=?`, head, id); err != nil {
		t.Fatal(err)
	}
}

func collectEvidenceText(t *testing.T, s *Store, refs ...db.TrafficRef) (string, error) {
	t.Helper()
	var texts []string
	err := s.EvidenceText(context.Background(), refs, func(text string) error { texts = append(texts, text); return nil })
	return strings.Join(texts, "\n"), err
}

// EvidenceText 把一组流量引用对应的原文逐段交出来：请求头、请求体、响应头、响应体；响应体
// 按 Content-Encoding 解压（录制侧存的是线上原始字节）；大正文从 blob 里读；重复的只读一次。
func TestStoreEvidenceText(t *testing.T) {
	s, _, _ := evidenceFixture(t)
	gzipHTML := "<html>gzip-node-02.example.test" + strings.Repeat(" padding", 50) + "</html>"
	seedExchange(t, s, "plain-1", []byte(`{"node":"plain-node-01.example.test"}`), false)
	seedExchange(t, s, "gzip-1", gzipBytes(t, []byte(gzipHTML)), false)
	setRespHead(t, s, "gzip-1", "HTTP 200\nContent-Type: text/html\nContent-Encoding: gzip\n")
	seedExchange(t, s, "big-1", append(bytes.Repeat([]byte("x"), 4000), []byte("spill-node-03.example.test")...), true)
	refs := []db.TrafficRef{{TrafficID: "plain-1", Role: "proof"}, {TrafficID: "gzip-1", Role: "proof"}, {TrafficID: "big-1", Role: "proof"}, {TrafficID: "plain-1", Role: "supporting"}}
	joined, err := collectEvidenceText(t, s, refs...)
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{"POST /test HTTP/1.1\nHost: fixture.local", `{}`, "plain-node-01.example.test", "Content-Encoding: gzip", gzipHTML, "spill-node-03.example.test"} {
		if !strings.Contains(joined, needle) {
			t.Errorf("交出来的原文里缺 %q", needle)
		}
	}
	if got := strings.Count(joined, "Host: fixture.local"); got != 3 {
		t.Errorf("三条流量各读一次，实际请求头出现 %d 次", got)
	}
}

// 解不了的编码不报错：声明了 gzip 但内容不是、或 br / zstd 这种没有解码器的，交原始字节；
// zlib 封装与裸 deflate 流都能解开。
func TestStoreEvidenceTextDecodingFallbacks(t *testing.T) {
	s, _, _ := evidenceFixture(t)
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	if _, err := zw.Write([]byte("zlib-node-04.example.test")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	var fbuf bytes.Buffer
	fw, err := flate.NewWriter(&fbuf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte("raw-deflate-node-05.example.test")); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	seedExchange(t, s, "notgzip-1", []byte("not-really-gzip-06.example.test"), false)
	setRespHead(t, s, "notgzip-1", "HTTP 200\nContent-Encoding: gzip\n")
	seedExchange(t, s, "br-1", []byte("brotli-declared-07.example.test"), false)
	setRespHead(t, s, "br-1", "HTTP 200\nContent-Encoding: br\n")
	seedExchange(t, s, "zlib-1", zbuf.Bytes(), false)
	setRespHead(t, s, "zlib-1", "HTTP 200\nContent-Encoding: deflate\n")
	seedExchange(t, s, "raw-1", fbuf.Bytes(), false)
	setRespHead(t, s, "raw-1", "HTTP 200\ncontent-encoding: Deflate \r\n")
	for id, needle := range map[string]string{
		"notgzip-1": "not-really-gzip-06.example.test",
		"br-1":      "brotli-declared-07.example.test",
		"zlib-1":    "zlib-node-04.example.test",
		"raw-1":     "raw-deflate-node-05.example.test",
	} {
		joined, err := collectEvidenceText(t, s, db.TrafficRef{TrafficID: id})
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if !strings.Contains(joined, needle) {
			t.Errorf("%s: 交出来的原文里缺 %q", id, needle)
		}
	}
}

func TestStoreEvidenceTextMissingExchange(t *testing.T) {
	s, _, _ := evidenceFixture(t)
	calls := 0
	err := s.EvidenceText(context.Background(), []db.TrafficRef{{TrafficID: "no-such-exchange"}}, func(string) error { calls++; return nil })
	if err == nil || !strings.Contains(err.Error(), "no-such-exchange") {
		t.Fatalf("流量不存在应报错并带上编号，实际 %v", err)
	}
	if calls != 0 {
		t.Fatalf("没读到流量不该交出任何原文，实际交了 %d 段", calls)
	}
	if _, err := collectEvidenceText(t, s); err != nil {
		t.Fatalf("没有引用时应直接返回：%v", err)
	}
}

// consume 中途不要了（返回错误）就停，错误原样带回。
func TestStoreEvidenceTextStopsWhenConsumerFails(t *testing.T) {
	s, _, _ := evidenceFixture(t)
	seedExchange(t, s, "plain-1", []byte(`{}`), false)
	seedExchange(t, s, "plain-2", []byte(`{}`), false)
	stop := io.ErrClosedPipe
	calls := 0
	err := s.EvidenceText(context.Background(), []db.TrafficRef{{TrafficID: "plain-1"}, {TrafficID: "plain-2"}}, func(string) error { calls++; return stop })
	if !errors.Is(err, stop) || calls != 1 {
		t.Fatalf("err=%v calls=%d, want stop 带回且只交了第一段", err, calls)
	}
}
