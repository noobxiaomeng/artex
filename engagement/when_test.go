package engagement

import "testing"

func TestCompileWhen(t *testing.T) {
	sig := Signals{Assets: 3, Facts: 0, Findings: 4, Evidenced: 4, Intents: 5, IntentDone: 5, GoalsMet: 1, TaskTerminal: true}
	cases := []struct {
		text string
		want bool
	}{
		{"assets > 0", true},
		{"assets > 3", false},
		{"assets >= 3", true},
		{"assets == 3", true},
		{"assets != 3", false},
		{"assets < 3", false},
		{"assets <= 3", true},
		{"facts > 0", false},
		{"assets > 0 || facts > 0", true},
		{"facts > 0 || assets > 0", true},
		{"facts > 0 || goals_met == 0", false},
		{"assets > 0 && findings > 0", true},
		{"assets > 0 && facts > 0", false},
		{"findings > 0 && evidenced >= findings", true},
		{"findings > 0 && evidenced > findings", false},
		{"reported > 0 || task_terminal", true},
		{"task_terminal", true},
		{"!task_terminal", false},
		{"!src_triage_done", true},
		{"src_triage_done", false},
		{"intents > 0 && intent_done >= intents", true},
		{"assets > 10 && facts > 0 || findings == 4", true}, // 与比或优先
		{"(assets > 10 || facts > 0) && findings == 4", false},
		{"!(assets > 10 || facts > 0)", true},
		{"goals_met > 0 || assets > 0", true},
		{"  assets\t>\n0 ", true},
	}
	for _, c := range cases {
		fn, err := compileWhen(c.text)
		if err != nil {
			t.Errorf("compileWhen(%q)：%v", c.text, err)
			continue
		}
		if got := fn(sig); got != c.want {
			t.Errorf("compileWhen(%q)(sig) = %v want %v", c.text, got, c.want)
		}
	}
	if names := SignalNames(); len(names) != 12 {
		t.Fatalf("信号清单：%v", names)
	}
}

func TestCompileWhenErrors(t *testing.T) {
	for _, text := range []string{
		"", "  ", "assets >", "assets > x", "assets > task_terminal", "assets > 1 2", "(assets > 0", "assets > 0)", "&& assets > 0",
		"assets > 0 &&", "assets !! > 0", "> 0", "nope", "assets == 1 == 2", "assets > 0 $", "task_terminal &&", "assets > (0",
	} {
		if _, err := compileWhen(text); err == nil {
			t.Errorf("compileWhen(%q) 应报错", text)
		}
	}
}
