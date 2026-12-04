package db

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
)

// TechnologiesByNode 只取锚定到该节点的资产上的指纹：出现它的资产多的排前面、同数按字母序，
// 不锚定在这个节点上的资产不算，没有返回空切片（不是 nil）。
func TestTechnologiesByNode(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("technologies by node", "anchored asset technologies")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)
	node, err := store.AddIntent(map[string]any{"summary": "测绘"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.AddIntent(map[string]any{"summary": "别的意图"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	as := d.Assets()
	ids := []int64{}
	t.Cleanup(func() {
		for _, id := range ids {
			_, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, id)
		}
	})
	seed := func(techs ...string) int64 {
		t.Helper()
		id, err := as.UpsertHTTPService(UpsertHTTPServiceReq{
			URL:          fmt.Sprintf("https://tech-%d-%d.example.com/", expID, len(ids)),
			Technologies: techs,
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		return id
	}
	for _, step := range []struct {
		node  int64
		techs []string
	}{
		{node, []string{"nginx", "Vue"}},
		{node, []string{" nginx ", ""}}, // 首尾空白与空项不算
		{other, []string{"Redis"}},      // 锚在别的节点上
		{node, nil},                     // 没有指纹的资产不影响结果
		{node, []string{"  ", ""}},
		{node, []string{"alpha"}}, // 只挂在 1 个资产上：排在 nginx 后面（其余同数的按字母序，不钉先后）
	} {
		if err := store.Anchor(step.node, seed(step.techs...)); err != nil {
			t.Fatal(err)
		}
	}

	got, err := store.TechnologiesByNode(node, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != "nginx" || !slices.Contains(got, "Vue") || !slices.Contains(got, "alpha") {
		t.Fatalf("TechnologiesByNode = %q，期望 nginx（挂在 2 个资产上）排第一，共 3 项（另有 Vue、alpha）", got)
	}
	limited, err := store.TechnologiesByNode(node, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(limited, []string{"nginx"}) {
		t.Fatalf("limit=1 时 = %q，期望只留 [nginx]", limited)
	}
	none, err := store.TechnologiesByNode(node+1000000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if none == nil || len(none) != 0 {
		t.Fatalf("没有锚定资产时应返回空切片，得到 %#v", none)
	}
}
