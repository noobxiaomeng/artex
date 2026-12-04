> 来源: 自 clown-src `知识库/recon-methodology.md` 文首「FOFA 最短语法」迁移（2026-11-19，FOFA 专职化）。

# FOFA 最短语法（备忘）

```
qbase64：查询语句 UTF-8 再 Base64
fields：host,ip,port,title,server
size：先小后翻；本种子结果可翻页，不是换种子

domain="target.com"
header="application/json"
body="actuator"
port="8080"
server="nginx" && domain="target.com"
cert.subject="品牌"
icon_hash="xxx"
status_code="200"
组合 && ；排除 !=

# edu.cn 顶层域被禁（domain="edu.cn" size 0）→ 组件横向用教育网 ASN 圈：
body="{组件指纹}" && asn="4538"        # AS4538=CERNET，命中后反查学校隶属（排除工信部/中科院主管）
# app="{中文名}" 名称不存在时免费报 820300，先 body 指纹试；org= 值难猜不如 asn
# 同 IP 泛解析伪域（*.xxx.xyz 指向同 edu IP）= CDN 噪声，按 IP 去重
```

- 列数不影响消耗（1 F 点/条），一次把要用的列都带上（`host,ip,port,title,server`）更省点。
- 资产先归约到业务簇根/品牌根再 `domain=`；叶子 host 条条刷会翻页翻不完。
- Quake/凤鸟类只补当前种子缺口，不当开场必跑（如可用）。
