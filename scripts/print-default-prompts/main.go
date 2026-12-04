// print-default-prompts dumps every built-in default prompt as JSON so the
// round15 DB prompt merge can use the exact current code defaults.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/Autumn-27/artex/agent"
)

func main() {
	out := map[string]string{}
	for k, v := range agent.BuiltinPromptSeeds() {
		out[k] = v
	}
	out["reporter"] = agent.ReporterDefaultPrompt
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
