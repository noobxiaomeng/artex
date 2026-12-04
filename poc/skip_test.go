package poc

import "testing"

// TestImportSkipLists 钉住目录导入的两份清单：版本库内部目录、密钥与证书、压缩包都不进库。
// 清单被清空或改名时这里先红。
func TestImportSkipLists(t *testing.T) {
	for _, dir := range []string{".git", ".svn", ".hg", "node_modules", "__pycache__"} {
		if !SkipDir(dir) {
			t.Errorf("目录 %q 不该进去", dir)
		}
	}
	for _, dir := range []string{"http", "cves", "templates", "data"} {
		if SkipDir(dir) {
			t.Errorf("普通目录 %q 不该跳过", dir)
		}
	}
	for _, ext := range []string{".png", ".zip", ".exe", ".pdf", ".ttf", ".pem", ".key", ".crt"} {
		if !BinaryExt(ext) {
			t.Errorf("扩展名 %q 不是文本素材，不该进去", ext)
		}
	}
	for _, ext := range []string{".yaml", ".yml", ".json", ".md", ".txt"} {
		if BinaryExt(ext) {
			t.Errorf("文本素材 %q 不该被排除掉", ext)
		}
	}
	// 调用方给的是 filepath.Ext 的原样结果，大小写不归调用方管。
	if !BinaryExt(".PNG") || !BinaryExt(".Zip") {
		t.Error("扩展名不分大小写")
	}
	if BinaryExt("") || BinaryExt("png") {
		t.Error("没有扩展名、或不带点的写法都不算（filepath.Ext 总是带点）")
	}
}
