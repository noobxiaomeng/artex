package agent

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// 本文件是模型发起的 Bash 子进程在代理设置之外的环境：几条让常用工具在这台机器上正常工作的默认值。
// 任务 #30 复盘：Windows 的 curl 经录制代理时吊销检查失败（32 道题的提示没拿到）；Python 在中文 Windows 上
// 按 GBK 输入输出，模型给自己加了 112 次 -X utf8 前缀。

// curlRCBody 是平台替 curl 生成的那份 .curlrc：吊销检查尽力而为——经录制代理时吊销查询发不出去，严格检查会让 https 请求
// 直接失败；证书确实被吊销时仍然拒绝（ssl-no-revoke 连后者也关了，直连时测「证书已吊销」会误判）。
const curlRCBody = "ssl-revoke-best-effort"

// toolHomeName 是数据目录下放平台生成的工具配置的子目录（模型写不进去：平台数据目录的写保护管着）。
const toolHomeName = ".toolhome"

var (
	curlHomeMu     sync.Mutex
	curlHomeFailed sync.Once
)

// localToolEnv 在 proxyEnv 之外补上本机的默认值（仅 Windows）：CURL_HOME 指向平台生成的 .curlrc，
// PYTHONIOENCODING / PYTHONUTF8 让 Python 按 UTF-8 输入输出、读写文件。平台进程的环境里已经设了的（空值不算）
// 用平台的那一份，并且在这里明确送进 shell：PYTHON* 过不了 shell 环境的白名单（shellenv.go），
// 不送的话运维的设置会被静默换成默认值。
// 没有代理、又不在 Windows 上时返回 nil（与 proxyEnv 相同：直接出网，环境不变）。
func localToolEnv(proxyAddr, caCert, dataDir string, windows bool) []string {
	env := proxyEnv(proxyAddr, caCert)
	if !windows {
		return env
	}
	if home := os.Getenv("CURL_HOME"); home != "" {
		env = append(env, "CURL_HOME="+home)
	} else if dir, ok := ensureCurlHome(dataDir); ok {
		env = append(env, "CURL_HOME="+dir)
	}
	for _, setting := range [][2]string{{"PYTHONIOENCODING", "utf-8"}, {"PYTHONUTF8", "1"}} {
		value := setting[1]
		if own := os.Getenv(setting[0]); own != "" {
			value = own
		}
		env = append(env, setting[0]+"="+value)
	}
	return env
}

// ensureCurlHome 在 <数据目录>/.toolhome 下放一份 .curlrc，返回那个目录（curl 到 $CURL_HOME 里找 .curlrc）。
// 内容已经对就不动它——每次建会话都会问一遍。写不进去时返回 false，命令照常跑，只是 curl 没有这份配置。
func ensureCurlHome(dataDir string) (string, bool) {
	if dataDir == "" {
		return "", false
	}
	dir := filepath.Join(dataDir, toolHomeName)
	rc := filepath.Join(dir, ".curlrc")
	curlHomeMu.Lock()
	defer curlHomeMu.Unlock()
	if body, err := os.ReadFile(rc); err == nil && strings.TrimSpace(string(body)) == curlRCBody {
		return dir, true
	}
	// 先写临时文件再改名：curl 可能正读着旧的那一份。
	err := os.MkdirAll(dir, 0o755)
	var tmp *os.File
	if err == nil {
		tmp, err = os.CreateTemp(dir, ".curlrc-*.tmp")
	}
	name := ""
	if tmp != nil {
		name = tmp.Name()
	}
	if err == nil {
		_, err = tmp.WriteString(curlRCBody + "\n")
	}
	if tmp != nil {
		if cerr := tmp.Close(); err == nil {
			err = cerr
		}
	}
	if err == nil {
		err = os.Rename(name, rc)
	}
	if err != nil {
		if name != "" {
			_ = os.Remove(name)
		}
		curlHomeFailed.Do(func() {
			log.Printf("[agent] 生成 curl 的配置失败，本次运行里 curl 不带 %s：%v", curlRCBody, err)
		})
		return "", false
	}
	return dir, true
}
