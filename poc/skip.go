package poc

import "strings"

// 目录导入共用的两份清单：界面的异步目录导入（server/poc_import.go）与运维工具
// scripts/poc-import 走同一条解析入库路径，哪些文件不进去也只在这里定一次。

// skipDirs 是目录导入不进去的目录：版本库的内部目录和依赖目录里没有素材，文件却成千上万。
var skipDirs = map[string]bool{".git": true, ".svn": true, ".hg": true, "node_modules": true, "__pycache__": true}

// SkipDir 报告目录导入要不要跳过这个目录（按目录名，区分大小写）。
func SkipDir(name string) bool { return skipDirs[name] }

// binaryExts 是明确不是文本素材的扩展名：图片、压缩包、可执行文件、字体、文档、密钥与证书。
var binaryExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".bmp": true, ".ico": true, ".svg": true,
	".zip": true, ".gz": true, ".tar": true, ".tgz": true, ".7z": true, ".rar": true, ".bz2": true, ".xz": true,
	".exe": true, ".dll": true, ".so": true, ".dylib": true, ".bin": true, ".class": true, ".jar": true, ".wasm": true,
	".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".ppt": true, ".pptx": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".mp3": true, ".mp4": true, ".mov": true, ".wav": true,
	".pyc": true, ".o": true, ".a": true, ".db": true, ".sqlite": true,
	".pem": true, ".key": true, ".p12": true, ".pfx": true, ".jks": true, ".crt": true, ".cer": true,
}

// BinaryExt 报告这个扩展名是不是明确不是文本素材；给 filepath.Ext 的原样结果，大小写不挑。
func BinaryExt(ext string) bool { return binaryExts[strings.ToLower(ext)] }
