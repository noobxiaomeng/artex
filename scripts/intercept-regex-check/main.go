// Offline regression probe for the V4 intercept defaults.
//
// This program only compiles regular expressions and evaluates in-memory
// tool_input strings. It never starts a command, opens a database, or sends
// network traffic. Patterns are read from db/intercept_defaults_v4.go via Go AST,
// so this probe always exercises the actual source constants rather than copies.
package main

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
)

type sample struct {
	name string
	text string
	hit  bool
}

func main() {
	source := flag.String("source", filepath.Join("db", "intercept_defaults_v4.go"), "path to the V4 default-rule source file")
	flag.Parse()
	patterns, err := readPatterns(*source)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read V4 source constants: %v\n", err)
		os.Exit(1)
	}
	compiled := make(map[string]*regexp.Regexp, len(patterns))
	for name, pattern := range patterns {
		re, err := regexp.Compile(pattern)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: compile error: %v\n", name, err)
			os.Exit(1)
		}
		compiled[name] = re
		fmt.Printf("PASS compile %s\n", name)
	}

	cases := []struct {
		pattern string
		samples []sample
	}{
		{"critical-directory", []sample{
			{name: "root", text: `{"command":"rm -rf /"}`, hit: true},
			{name: "etc", text: `{"command":"rm /etc/passwd"}`, hit: true},
			{name: "quoted-etc", text: `{"command":"rm \"/etc/passwd\""}`, hit: true},
			{name: "tmp-file", text: `{"command":"rm /tmp/artex-note.txt"}`, hit: false},
			{name: "etcetera", text: `{"command":"rm /etcetera/note"}`, hit: false},
		}},
		{"disk-write", []sample{
			{name: "device", text: `{"command":"dd if=x of=/dev/sda"}`, hit: true},
			{name: "copy", text: `{"command":"dd if=sample.bin of=copy.bin"}`, hit: false},
			{name: "quoted-device", text: `{"command":"dd if=x of=\"/dev/sda\""}`, hit: true},
		}},
		{"shutdown", []sample{
			{name: "reboot-command", text: `{"command":"reboot now"}`, hit: true},
			{name: "shutdown-command", text: `{"command":"shutdown -h now"}`, hit: true},
			{name: "url-path", text: `{"url":"https://example.test/reboot/status"}`, hit: false},
			{name: "word-in-url", text: `{"url":"https://reboot.example.test/"}`, hit: false},
		}},
		{"destructive-system", []sample{
			{name: "rm-root", text: `{"command":"rm -rf /"}`, hit: true},
			{name: "mkfs", text: `{"command":"mkfs.ext4 /dev/sda"}`, hit: true},
			{name: "device-write", text: `{"command":"dd if=x of=/dev/sda"}`, hit: true},
			{name: "reboot-url", text: `{"url":"https://example.test/reboot/status"}`, hit: false},
		}},
	}

	failures := 0
	for _, group := range cases {
		for _, tc := range group.samples {
			got := compiled[group.pattern].MatchString(tc.text)
			if got != tc.hit {
				fmt.Printf("FAIL %s/%s: got=%t want=%t\n", group.pattern, tc.name, got, tc.hit)
				failures++
				continue
			}
			fmt.Printf("PASS %s/%s\n", group.pattern, tc.name)
		}
	}
	if failures != 0 {
		os.Exit(1)
	}
}

func readPatterns(path string) (map[string]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		return nil, err
	}
	expressions := map[string]ast.Expr{}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			value := spec.(*ast.ValueSpec)
			if len(value.Values) != len(value.Names) {
				return nil, fmt.Errorf("constant declaration at %d lacks explicit values", value.Pos())
			}
			for index, name := range value.Names {
				expressions[name.Name] = value.Values[index]
			}
		}
	}
	values := map[string]string{}
	visiting := map[string]bool{}
	var eval func(ast.Expr) (string, error)
	eval = func(expr ast.Expr) (string, error) {
		switch value := expr.(type) {
		case *ast.BasicLit:
			if value.Kind == token.STRING {
				return strconv.Unquote(value.Value)
			}
		case *ast.Ident:
			if cached, ok := values[value.Name]; ok {
				return cached, nil
			}
			decl, ok := expressions[value.Name]
			if !ok || visiting[value.Name] {
				return "", fmt.Errorf("unresolved or cyclic constant %q", value.Name)
			}
			visiting[value.Name] = true
			result, err := eval(decl)
			delete(visiting, value.Name)
			if err == nil {
				values[value.Name] = result
			}
			return result, err
		case *ast.BinaryExpr:
			if value.Op == token.ADD {
				left, err := eval(value.X)
				if err != nil {
					return "", err
				}
				right, err := eval(value.Y)
				return left + right, err
			}
		case *ast.ParenExpr:
			return eval(value.X)
		}
		return "", fmt.Errorf("unsupported string constant expression %T", expr)
	}
	patterns := map[string]string{}
	for label, name := range map[string]string{
		"critical-directory": "criticalDirectoryPattern",
		"disk-write":         "diskWritePattern",
		"shutdown":           "shutdownCommandPattern",
		"destructive-system": "destructiveSystemPattern",
	} {
		pattern, err := eval(ast.NewIdent(name))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		patterns[label] = pattern
	}
	return patterns, nil
}
