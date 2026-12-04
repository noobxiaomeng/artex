# vendor/（大体积工具与词表 · 发行版不随包）

> 外发版按打包纪律剔除了本目录下的大二进制与词表（`dnsx.zip`、`httpx.zip`、
> `subfinder.zip`、`subdomains-top1million-110000.txt`，合计约 40MB）。脚本与手册
> （`scripts/cloud/` 其余全部）原样保留，机制不受影响。

自行补齐（放回本目录即可）：

| 文件 | 用途 | 来源 |
|------|------|------|
| `subfinder.zip` / `httpx.zip` / `dnsx.zip` | 云上三件套（解压后进 `/opt/src-scout/bin/`） | 各工具官方 GitHub Releases（ProjectDiscovery，MIT） |
| `subdomains-top1million-110000.txt` | dnsx 主动枚举词表（约 11 万行） | SecLists / 公开子域词表 |

服务器侧对应路径：`/opt/src-scout/vendor/`（wordlists 在 `vendor/wordlists/`，intel 同步产物在 `vendor/intel/`）。
装机流程见 `scripts/cloud/README.md` 与 `bootstrap.sh`。
