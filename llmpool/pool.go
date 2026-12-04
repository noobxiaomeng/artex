package llmpool

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/norma/noa"
	"sync/atomic"

	"github.com/Autumn-27/norma/llm"
)

// Member is one LLM profile in the chain, already built into a provider (wrapped
// with the recorder by the caller, so a failed attempt is still recorded under
// its own profile name).
type Member struct {
	ID       int64  // llm_profiles.id
	Name     string // profile name, for logs / UI
	Model    string
	Format   string // "anthropic" | "openai"
	Priority int    // the profile's configured priority (display only)
	Active   bool   // is_default (display only)
	// Rank is the ordering key the caller assigned: higher goes first, and members
	// sharing a Rank take turns leading (load-spreading across duplicate keys).
	// The caller encodes "active profile heads the chain" as a Rank above every
	// user-settable priority, so this type needs no policy of its own.
	Rank int
	// WindowTokens is the profile's context window in tokens. A member whose
	// window can't hold the request is skipped rather than made to fail on it.
	WindowTokens int
	Prov         llm.Provider
}

// RankActive is the Rank the caller gives the chain head (the active profile, or
// an explicitly bound one) so it always outranks any configured priority.
const RankActive = int(^uint(0)>>1) - 1

// ErrExhausted is returned when every member of the chain failed.
var ErrExhausted = errors.New("LLM 轮询：所有配置均不可用")

// Pool is an llm.Provider that fails over across an ordered chain of members.
// It is safe for concurrent use: members are immutable after construction and
// all mutable state lives in the shared Registry.
type Pool struct {
	members []*Member // in chain order (active first, then priority DESC)
	health  *Registry
	rr      atomic.Uint64 // rotates the starting point within an equal-priority group
	// inflight bounds CONCURRENT in-flight requests across the whole pool
	// (max_concurrency, upstream #54: a rate-per-second limit alone lets actual
	// in-flight climb to 9-54 under worker bursts, and each 429 then multiplies).
	// nil = unlimited.
	inflight chan struct{}
	// rotateAll makes EVERY member take turns leading, not just equal-rank runs
	// (see SetRotateAll). Used when the members are interchangeable endpoints of
	// one gateway — one key, several addresses — and the operator wants
	// round-robin rather than "preferred first, others only on failure". Failover
	// is unchanged: the rotated order is still walked end-to-end when the leader
	// fails. Immutable once the pool is shared.
	rotateAll bool
}

// New builds a Pool over members (already in chain order). Returns nil when the
// chain is empty. A single-member chain is still a valid Pool — it just behaves
// exactly like the bare provider.
func New(members []*Member, health *Registry) *Pool {
	return NewWithInflight(members, health, 0)
}

// NewWithInflight is New with a concurrent in-flight cap (>0 enables; 0 = off).
func NewWithInflight(members []*Member, health *Registry, maxInflight int) *Pool {
	if len(members) == 0 {
		return nil
	}
	if health == nil {
		health = NewRegistry(nil, nil)
	}
	p := &Pool{members: members, health: health}
	if maxInflight > 0 {
		p.inflight = make(chan struct{}, maxInflight)
	}
	return p
}

// SetRotateAll switches the pool between preferred-first ordering and full
// round-robin. Chainable for construction — call it before the pool is shared;
// to change a live chain, build a fresh pool instead of toggling this.
func (p *Pool) SetRotateAll(on bool) *Pool {
	p.rotateAll = on
	return p
}

// acquire blocks until an in-flight slot is available (or ctx dies). Non-blocking
// when the cap is off.
func (p *Pool) acquire(ctx context.Context) error {
	if p.inflight == nil {
		return nil
	}
	select {
	case p.inflight <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *Pool) release() {
	if p.inflight != nil {
		<-p.inflight
	}
}

// Members returns the chain in order (read-only).
func (p *Pool) Members() []*Member { return p.members }

// Head returns the first member of the chain.
func (p *Pool) Head() *Member { return p.members[0] }

// Stream implements llm.Provider with failover.
//
// The one hard rule: a member may only be abandoned BEFORE it has yielded any
// event. Once text or a tool_use has reached the caller, re-sending the same
// request to another model would duplicate output and corrupt the conversation
// history — so a mid-stream failure is surfaced as-is and left to the agent
// harness's resume logic. Fortunately the failures this exists for (402 no
// credit, 401 bad key, 429, 5xx) all surface during request establishment,
// before the body is read, so they always land in the safe window.
func (p *Pool) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	order := p.order(req)
	return func(yield func(llm.StreamEvent, error) bool) {
		if err := p.acquire(ctx); err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		defer p.release()
		var lastErr error
		for i, m := range order {
			emitted := false
			var failed error
			for ev, err := range m.Prov.Stream(ctx, req) {
				if err != nil && !emitted && ShouldFailover(ctx, err) {
					failed = err
					break // safe window: nothing reached the caller yet
				}
				emitted = true
				if !yield(ev, err) {
					return // caller stopped consuming (cancel / early exit)
				}
				if err != nil {
					return // terminal error already handed to the caller
				}
			}
			if failed == nil {
				p.health.Pass(m.ID) // completed (or failed in a non-failover way)
				return
			}
			lastErr = failed
			hard := isHardFailure(failed)
			if p.health.Trip(m.ID, trimErr(failed), hard) {
				log.Printf("[llmpool] 配置 %q(%s) 已熔断：%s", m.Name, m.Model, trimErr(failed))
			}
			if i+1 < len(order) {
				n := order[i+1]
				log.Printf("[llmpool] LLM 故障转移：%q(%s) → %q(%s)，原因：%s",
					m.Name, m.Model, n.Name, n.Model, trimErr(failed))
			}
		}
		if lastErr == nil {
			lastErr = ErrExhausted
		}
		log.Printf("[llmpool] 轮询链已耗尽(%d 个配置全部失败)，最后错误：%s", len(order), trimErr(lastErr))
		yield(llm.StreamEvent{}, fmt.Errorf("%w：%v", ErrExhausted, lastErr))
	}
}

// Complete implements llm.Provider with failover for non-streaming calls. A
// non-streaming request is atomic — it never delivers partial output — so every
// failover-eligible failure lands in the safe window and the next member can be
// tried without risk of duplicated output. Mirrors Stream's health-tripping and
// chain-exhaustion behavior.
func (p *Pool) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if err := p.acquire(ctx); err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	defer p.release()
	order := p.order(req)
	var lastErr error
	for i, m := range order {
		msg, sr, usage, err := m.Prov.Complete(ctx, req)
		if err == nil {
			p.health.Pass(m.ID)
			return msg, sr, usage, nil
		}
		if !ShouldFailover(ctx, err) {
			// Non-failover error (e.g. ctx cancel, deterministic 4xx): surface as-is
			// without tripping health, matching Stream's non-failover path.
			p.health.Pass(m.ID)
			return llm.Message{}, "", llm.Usage{}, err
		}
		lastErr = err
		hard := isHardFailure(err)
		if p.health.Trip(m.ID, trimErr(err), hard) {
			log.Printf("[llmpool] 配置 %q(%s) 已熔断：%s", m.Name, m.Model, trimErr(err))
		}
		if i+1 < len(order) {
			n := order[i+1]
			log.Printf("[llmpool] LLM 故障转移：%q(%s) → %q(%s)，原因：%s",
				m.Name, m.Model, n.Name, n.Model, trimErr(err))
		}
	}
	if lastErr == nil {
		lastErr = ErrExhausted
	}
	log.Printf("[llmpool] 轮询链已耗尽(%d 个配置全部失败)，最后错误：%s", len(order), trimErr(lastErr))
	return llm.Message{}, "", llm.Usage{}, fmt.Errorf("%w：%v", ErrExhausted, lastErr)
}

// order picks the members to try, in order: skip those in a cooling-off window
// and those whose context window can't hold this request, then rotate within each
// equal-priority group so same-priority profiles share the load — or, with
// rotate-all on, across the whole chain so every profile takes a turn leading.
// Never returns an empty slice — if everything is filtered out, the head of the
// chain is tried anyway, since stalling the engine is worse than one more failed
// request.
func (p *Pool) order(req llm.CompletionRequest) []*Member {
	est := estimateTokens(req)
	var open []*Member
	for _, m := range p.members {
		if p.health.IsOpen(m.ID) {
			continue
		}
		if m.WindowTokens > 0 && est > m.WindowTokens {
			continue // would 400 on length — not a useful failover target
		}
		open = append(open, m)
	}
	if len(open) == 0 {
		return p.members[:1] // last resort: probe the head rather than stall
	}
	if p.rotateAll {
		return rotateSlice(open, p.rr.Add(1)-1)
	}
	return rotateGroups(open, p.rr.Add(1)-1)
}

// rotateSlice rotates the whole slice by n, so every member — whatever its rank —
// takes a turn leading. Failover then continues from the leader through the rest
// of the rotated order.
func rotateSlice(in []*Member, n uint64) []*Member {
	if len(in) < 2 {
		return in
	}
	off := int(n % uint64(len(in)))
	out := make([]*Member, 0, len(in))
	for k := range in {
		out = append(out, in[(k+off)%len(in)])
	}
	return out
}

// rotateGroups rotates each run of equal-ranked members by n, so profiles sharing
// a priority take turns going first (free load-spreading across duplicate keys).
// The chain head has its own Rank and always stays at the front.
func rotateGroups(in []*Member, n uint64) []*Member {
	out := make([]*Member, 0, len(in))
	for i := 0; i < len(in); {
		j := i + 1
		for j < len(in) && in[j].Rank == in[i].Rank {
			j++
		}
		g := in[i:j]
		if len(g) > 1 {
			off := int(n % uint64(len(g)))
			for k := range g {
				out = append(out, g[(k+off)%len(g)])
			}
		} else {
			out = append(out, g...)
		}
		i = j
	}
	return out
}

// statusRe pulls the HTTP status out of the SDK's error text, which is formatted
// as "<prefix>: status <code>: <body>" (norma/llm/retry.go). The SDK exposes no
// typed error, so the string is what we have.
var statusRe = regexp.MustCompile(`status (\d{3})`)

// retryAfterRe extracts the Retry-After hint from the error text. The SDK
// (norma/llm/retry.go) appends it as "retry-after=<seconds>" when the
// upstream sends the header, so we can honor per-request backoff hints.
var retryAfterRe = regexp.MustCompile(`retry-after=(\d+)`)

// statusOf returns the HTTP status carried by err, or 0 if it isn't one.
func statusOf(err error) int {
	m := statusRe.FindStringSubmatch(err.Error())
	if m == nil {
		return 0
	}
	code, _ := strconv.Atoi(m[1])
	return code
}

// retryAfterOf returns the Retry-After seconds carried by err, or 0 if none.
func retryAfterOf(err error) int {
	if err == nil {
		return 0
	}
	m := retryAfterRe.FindStringSubmatch(err.Error())
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// ShouldFailover reports whether err justifies trying the next profile. It is
// exported for the task chain's 全员轮转 (server/task_llm.go), which falls back
// along its own turn and must agree with the pool on what counts as a member
// failure.
//
// Never fails over on context cancellation — that's the user stopping a task or a
// task-level timeout, and burning a backup key on it would both waste credit and
// pollute the run's termination diagnosis. Never on 400 either: a malformed or
// over-long request fails identically everywhere.
func ShouldFailover(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	switch code := statusOf(err); {
	case code == 0:
		return true // no status → transport-level failure (reset / DNS / timeout)
	case code == 400:
		return false // bad or over-long request: identical everywhere
	case code == 429:
		// 限流不是成员故障：切同账号备选会把一次 429 放大成 3-4 次无效请求
		// （上游 #54 实测在飞 9-54 双层放大）。上抛给重试层退避后走原链路。
		return false
	case code == 401, code == 402, code == 403, code == 404, code == 408:
		return true
	case code >= 500:
		return true
	}
	return false
}

// isHardFailure reports whether the failure is deterministic (the profile will
// keep failing until a human fixes it) rather than transient. Hard failures open
// the breaker on the first occurrence.
func isHardFailure(err error) bool {
	switch statusOf(err) {
	case 401, 402, 403, 404:
		return true
	}
	return false
}

// trimErr shortens an error for logs/UI — provider bodies can be long.
func trimErr(err error) string {
	s := strings.TrimSpace(strings.ReplaceAll(err.Error(), "\n", " "))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// estimateTokens roughly sizes a request so members whose context window clearly
// can't hold it are skipped. CJK-aware（ARTEX 提示词几乎全中文，UTF-8 字节÷3.5
// 会系统性低估 3 倍上下，窗口过滤形同虚设）：复用 noa 的 rune 级计数
// （CJK 1:1、其他 4:1），并整体上浮 15% 保持"宁多勿少"的偏置。
func estimateTokens(req llm.CompletionRequest) int {
	n := 0
	for _, s := range req.System {
		n += noa.DefaultCountTokens(s)
	}
	for _, m := range req.Messages {
		n += countBlockTokens(m.Content)
	}
	for _, t := range req.Tools {
		// InputSchema is a decoded map, so its serialized size isn't available
		// cheaply — charge a flat ~120 chars per top-level property instead.
		n += noa.DefaultCountTokens(t.Name) + noa.DefaultCountTokens(t.Description) + len(t.InputSchema)*30
	}
	return n * 115 / 100
}

// countBlockTokens 递归计一个 block 组的 rune 级 token（含 tool 输入 JSON 与
// 思考段——旧的 blocksLen 只量字节且只看 Text，中文低估、Thinking 漏计）。
func countBlockTokens(bs []llm.ContentBlock) int {
	n := 0
	for _, b := range bs {
		n += noa.DefaultCountTokens(b.Text) + noa.DefaultCountTokens(b.Thinking) + noa.DefaultCountTokens(string(b.Input)) + noa.DefaultCountTokens(b.Name)
		if len(b.Content) > 0 {
			n += countBlockTokens(b.Content)
		}
	}
	return n
}
