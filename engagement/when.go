package engagement

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// 闸门的数据条件：一门很小的表达式语言，只有与 / 或 / 非 / 比较。
//
//	expr   := term {"||" term}
//	term   := factor {"&&" factor}
//	factor := "!" factor | "(" expr ")" | signal [ op operand ]
//	op     := ">" | ">=" | "<" | "<=" | "==" | "!="
//
// 计数信号（assets、findings…）必须比较；布尔信号（task_terminal、src_triage_done）只能单独用。
// 定义里的每一条在加载时编译一次，写错了启动就报错。

type cond func(Signals) bool

var whenTokenRe = regexp.MustCompile(`^\s*(>=|<=|==|!=|&&|\|\||[><!()]|[A-Za-z_][A-Za-z0-9_]*|\d+)`)

var comparisonOps = map[string]bool{">": true, ">=": true, "<": true, "<=": true, "==": true, "!=": true}

// signalIsBool 报告一个信号是不是布尔型；名字不认识时 ok 为 false。
func signalIsBool(name string) (isBool, ok bool) {
	switch name {
	case "task_terminal", "src_triage_done":
		return true, true
	case "assets", "facts", "findings", "confirmed", "evidenced", "reported", "intents", "intent_done", "goals_met", "goals_total":
		return false, true
	}
	return false, false
}

// SignalNames 是条件里能用的全部信号。
func SignalNames() []string {
	return []string{"assets", "facts", "findings", "confirmed", "evidenced", "reported", "intents", "intent_done", "goals_met",
		"goals_total", "task_terminal", "src_triage_done"}
}

// compileWhen 把一条条件编译成求值函数。
func compileWhen(text string) (cond, error) {
	var tokens []string
	rest := text
	for strings.TrimSpace(rest) != "" {
		m := whenTokenRe.FindStringSubmatch(rest)
		if m == nil {
			return nil, fmt.Errorf("认不出 %q", strings.TrimSpace(rest))
		}
		tokens = append(tokens, m[1])
		rest = rest[len(m[0]):]
	}
	if len(tokens) == 0 {
		return nil, fmt.Errorf("条件是空的")
	}
	p := whenParser{tokens: tokens}
	fn, err := p.expr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(tokens) {
		return nil, fmt.Errorf("多出来的是 %q", strings.Join(tokens[p.pos:], " "))
	}
	return fn, nil
}

type whenParser struct {
	tokens []string
	pos    int
}

func (p *whenParser) peek() string {
	if p.pos < len(p.tokens) {
		return p.tokens[p.pos]
	}
	return ""
}

func (p *whenParser) next() string {
	tok := p.peek()
	if tok != "" {
		p.pos++
	}
	return tok
}

func (p *whenParser) expr() (cond, error) {
	left, err := p.term()
	if err != nil {
		return nil, err
	}
	for p.peek() == "||" {
		p.next()
		right, err := p.term()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(s Signals) bool { return l(s) || r(s) }
	}
	return left, nil
}

func (p *whenParser) term() (cond, error) {
	left, err := p.factor()
	if err != nil {
		return nil, err
	}
	for p.peek() == "&&" {
		p.next()
		right, err := p.factor()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(s Signals) bool { return l(s) && r(s) }
	}
	return left, nil
}

func (p *whenParser) factor() (cond, error) {
	tok := p.next()
	switch tok {
	case "":
		return nil, fmt.Errorf("条件没写完")
	case "!":
		inner, err := p.factor()
		if err != nil {
			return nil, err
		}
		return func(s Signals) bool { return !inner(s) }, nil
	case "(":
		inner, err := p.expr()
		if err != nil {
			return nil, err
		}
		if p.next() != ")" {
			return nil, fmt.Errorf("缺右括号")
		}
		return inner, nil
	case ")", "&&", "||":
		return nil, fmt.Errorf("%q 位置不对", tok)
	}
	if comparisonOps[tok] {
		return nil, fmt.Errorf("比较运算符 %q 前面缺信号", tok)
	}
	isBool, ok := signalIsBool(tok)
	if !ok {
		return nil, fmt.Errorf("未知信号 %q", tok)
	}
	if !comparisonOps[p.peek()] {
		if !isBool {
			return nil, fmt.Errorf("计数信号 %q 必须比较（如 %s > 0）", tok, tok)
		}
		return flagCond(tok), nil
	}
	op := p.next()
	operand := p.next()
	if operand == "" || comparisonOps[operand] || operand == ")" {
		return nil, fmt.Errorf("%s %s 后面缺数字或信号", tok, op)
	}
	left := tok
	if isBool {
		return nil, fmt.Errorf("布尔信号 %q 不能比较", tok)
	}
	var leftFn, rightFn func(Signals) int64
	leftFn = func(s Signals) int64 { return s.value(left) }
	if n, err := strconv.ParseInt(operand, 10, 64); err == nil {
		rightFn = func(Signals) int64 { return n }
	} else {
		if boolSig, known := signalIsBool(operand); !known || boolSig {
			return nil, fmt.Errorf("比较的右边 %q 不是计数信号", operand)
		}
		rightFn = func(s Signals) int64 { return s.value(operand) }
	}
	return func(s Signals) bool { return compare(leftFn(s), op, rightFn(s)) }, nil
}

func flagCond(name string) cond {
	return func(s Signals) bool { return s.value(name) == 1 }
}

func compare(a int64, op string, b int64) bool {
	switch op {
	case ">":
		return a > b
	case ">=":
		return a >= b
	case "<":
		return a < b
	case "<=":
		return a <= b
	case "==":
		return a == b
	default:
		return a != b
	}
}

// value 取一个信号的值；布尔信号是 0 / 1。名字在编译时校验过，这里不用再判。
func (s Signals) value(name string) int64 {
	switch name {
	case "assets":
		return s.Assets
	case "facts":
		return s.Facts
	case "findings":
		return s.Findings
	case "confirmed":
		return s.Confirmed
	case "evidenced":
		return s.Evidenced
	case "reported":
		return s.Reported
	case "intents":
		return s.Intents
	case "intent_done":
		return s.IntentDone
	case "goals_met":
		return s.GoalsMet
	case "goals_total":
		return s.GoalsTotal
	case "src_triage_done":
		return b2i(s.SRCTriageDone)
	default:
		return b2i(s.TaskTerminal)
	}
}

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
