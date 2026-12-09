package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestVulnIntelSettingsProxyMaskRoundTrip：设置接口 GET 回包把代理口令打码成 ***，前端原样回填进可编辑
// 输入框；管理员改主机/端口再保存时，PUT 回来的 proxy 里就带着字面量 ***。后端若把它当口令落库，
// 此后 NVD/KEV/EPSS 取数认证失败，真实口令从界面再也取不回——所以 PUT 见到 *** 必须换回已保存的原值。
func TestVulnIntelSettingsProxyMaskRoundTrip(t *testing.T) {
	m := viSyncTestDB(t)
	s := &Server{m: m, vulnIntel: newVulnintelRuntime()}

	const saved = "http://alice:s3cret-pw@proxy.old.example:7897"
	if code, body := viCall(t, s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings",
		`{"proxy":"`+saved+`"}`); code != http.StatusOK {
		t.Fatalf("带账号口令的代理地址应当收下：%d %v", code, body)
	}
	<-s.vulnIntel.kickCh

	// 界面拿到的就是打码值。
	code, body := viCall(t, s.vulnintelGetSettings, "GET", "/api/vulnintel/settings", "")
	if code != http.StatusOK || body["proxy"] != "http://alice:***@proxy.old.example:7897" {
		t.Fatalf("回包应打码：%d %v", code, body)
	}

	// 管理员改了主机（口令仍是打码值），原样 PUT 回去。
	code, body = viCall(t, s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings",
		`{"proxy":"http://alice:***@proxy.new.example:7897"}`)
	if code != http.StatusOK {
		t.Fatalf("改主机的 PUT 应当成功：%d %v", code, body)
	}
	<-s.vulnIntel.kickCh
	v, ok, err := m.pg.GetSetting(db.SettingVulnIntelProxy)
	if err != nil || !ok {
		t.Fatalf("读代理设置：%q %v %v", v, ok, err)
	}
	if strings.Contains(v, "***") {
		t.Fatalf("打码值被当口令落库了：%q", v)
	}
	if v != "http://alice:s3cret-pw@proxy.new.example:7897" {
		t.Fatalf("应当换回已保存的口令、只改主机：%q", v)
	}
	// 回包仍是打码值，真实口令不出去。
	_, body = viCall(t, s.vulnintelGetSettings, "GET", "/api/vulnintel/settings", "")
	if body["proxy"] != "http://alice:***@proxy.new.example:7897" {
		t.Fatalf("回包应打码：%v", body)
	}

	// 只把打码值原样 PUT 回来（什么都没改）：库里仍是原口令。
	code, _ = viCall(t, s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings",
		`{"proxy":"http://alice:***@proxy.new.example:7897"}`)
	if code != http.StatusOK {
		t.Fatalf("原样 PUT 打码值应当成功：%d", code)
	}
	<-s.vulnIntel.kickCh
	if v, _, _ = m.pg.GetSetting(db.SettingVulnIntelProxy); v != "http://alice:s3cret-pw@proxy.new.example:7897" {
		t.Fatalf("原样 PUT 打码值后库里的口令变了：%q", v)
	}

	// 没有已保存的代理、又只给了打码值：不能落一个 *** 进去。
	if code, _ = viCall(t, s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings", `{"proxy":""}`); code != http.StatusOK {
		t.Fatal("清空代理应当成功")
	}
	<-s.vulnIntel.kickCh
	if code, body = viCall(t, s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings",
		`{"proxy":"http://bob:***@proxy.third.example:1080"}`); code != http.StatusBadRequest {
		t.Fatalf("没有可恢复的口令时不该收下打码值：%d %v", code, body)
	}
	if v, ok, _ = m.pg.GetSetting(db.SettingVulnIntelProxy); ok && strings.Contains(v, "***") {
		t.Fatalf("库里落了打码值：%q", v)
	}
}
