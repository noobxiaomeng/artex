package vulnintel

// aliases 是指纹里常见的叫法 → NVD 的 CPE 产品名（都已是产品键的形态：小写、空格分开）。
//
// 只收对得上某一个具体 CPE 产品的；一个叫法对好几个产品的（citrix gateway、ivanti、java）不收，宁可少命中也别错认。
// 键与值都走 ProductKey。条数按实测命中补（现 29 条，设计稿写的是「40 条上下」）：词元子集规则本来就能对上的叫法
// 不必收（tomcat 自己就对得上 apache tomcat），收了的也不冲突（vcenter → vcenter server 两头都查得到）。
var aliases = map[string]string{
	"httpd":                "apache http server",
	"apache":               "apache http server",
	"apache httpd":         "apache http server",
	"iis":                  "internet information services",
	"exchange":             "exchange server",
	"msexchange":           "exchange server",
	"ms exchange":          "exchange server",
	"vcenter":              "vcenter server",
	"vmware vcenter":       "vcenter server",
	"spring":               "spring framework",
	"struts2":              "struts",
	"weblogic":             "weblogic server",
	"websphere":            "websphere application server",
	"sharepoint":           "sharepoint server",
	"microsoft sharepoint": "sharepoint server",
	"mssql":                "sql server",
	"sqlserver":            "sql server",
	"ms sql server":        "sql server",
	"fortigate":            "fortios",
	"fortinet fortigate":   "fortios",
	"pulse secure":         "pulse connect secure",
	"asa":                  "adaptive security appliance",
	"netscaler":            "application delivery controller",
	"citrix adc":           "application delivery controller",
	"log4j2":               "log4j",
	"goanywhere":           "goanywhere mft",
	"solarwinds orion":     "orion",
	"7zip":                 "7 zip",
	"atlassian bitbucket":  "bitbucket",
}
