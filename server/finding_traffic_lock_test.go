package server

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// store.WithBinding holds the process-wide evidence advisory lock for the whole
// callback (evidence/store.go:226 → DB.WithEvidenceTx → pg_advisory_xact_lock).
// readEvidencePreview is O(body size): OpenBody → verifyFile sha256-hashes the
// entire blob just to serve the first 8 KiB. Calling it inside the callback
// therefore stalls every evidence write for the size of the body — which is what
// the comment on getFindingTrafficBody (finding_traffic.go:331-333) explicitly
// says must not happen, and what the body/download paths already avoid by using
// store.Binding instead.
//
// A timing assertion would be flaky (the hash is fast on a small fixture), so
// this pins the property directly: no function in this package may call
// readEvidencePreview from inside a WithBinding callback.
func TestEvidencePreviewsAreReadOutsideTheBindingLock(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Dir(thisFile)
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var offenders []string
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, isCall := n.(*ast.CallExpr)
			if !isCall {
				return true
			}
			sel, isSel := call.Fun.(*ast.SelectorExpr)
			if !isSel || sel.Sel == nil || sel.Sel.Name != "WithBinding" {
				return true
			}
			for _, arg := range call.Args {
				lit, isLit := arg.(*ast.FuncLit)
				if !isLit || lit.Body == nil {
					continue
				}
				ast.Inspect(lit.Body, func(inner ast.Node) bool {
					c, ok := inner.(*ast.CallExpr)
					if !ok {
						return true
					}
					if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "readEvidencePreview" {
						offenders = append(offenders, fset.Position(c.Pos()).String())
					}
					return true
				})
			}
			return true
		})
	}
	sort.Strings(offenders)
	if len(offenders) > 0 {
		t.Fatalf("readEvidencePreview is called inside a store.WithBinding callback — that holds the "+
			"evidence advisory lock while hashing the whole body:\n  %s\nResolve the binding with "+
			"store.Binding first, then read the preview after the lock is released.",
			strings.Join(offenders, "\n  "))
	}
}

// The preview handlers must still work after the split: the detail endpoint has
// to return both sides and an unknown binding has to stay a 404.
func TestFindingTrafficDetailStillServesBothSides(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	body := []byte("hello evidence\x00\xff")
	seedServerEvidenceFlow(t, s, "detail-split", body)
	base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
	w := req("POST", base, `{"traffic_refs":[{"traffic_id":"detail-split","role":"proof"}]}`)
	if w.Code != 200 {
		t.Fatalf("bind: %d %s", w.Code, w.Body)
	}
	var list db.FindingTraffic
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Bindings) != 1 {
		t.Fatalf("bindings=%d", len(list.Bindings))
	}
	detail := req("GET", fmt.Sprintf("%s/%d", base, list.Bindings[0].ID), "")
	if detail.Code != 200 {
		t.Fatalf("detail: %d %s", detail.Code, detail.Body)
	}
	var payload map[string]any
	if err := json.Unmarshal(detail.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"binding", "request", "response"} {
		if _, ok := payload[key]; !ok {
			t.Fatalf("detail response is missing %q: %s", key, detail.Body)
		}
	}
	// An unknown binding id is a clean 404, not a 500 out of the split lookup.
	if other := req("GET", base+"/999999", ""); other.Code != 404 {
		t.Fatalf("unknown binding status=%d body=%s", other.Code, other.Body)
	}
}
