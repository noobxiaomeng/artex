# 来源与清单（attack-playbooks / playbooks）

- 上游：yaklang/hack-skills，<https://github.com/yaklang/hack-skills>（MIT License，Copyright (c) 2026 VillanCh；许可证原文见同目录 `LICENSE-hack-skills`）
- 搬入的提交：`b10dc8f87bfa323278bceb0260093ffbf819bf3b`（上游提交时间 2026-12-03T17:35:22+08:00）
- 搬入时间：2026-12-04 04:33（UTC+8）；工具：运维工作区 `scripts/vendor-hack-skills.py`（按字节拷贝，不改内容）
- 规模：166 个 .md 文件，103 个专题目录，1847745 字节；清掉的旧文件：0
- 入口是上一级的 `SKILL.md`（中文索引与边界）；这里每个专题的 `SKILL.md` 是该专题的正文，同目录其它 .md 是补充材料。
- 索引里没列的专题（二进制利用、内核、密码学、移动端、取证、区块链等）也在这个目录里，是为了专题之间的相对链接不断；按需再开。

## 专题目录

- 401-403-bypass-techniques
- active-directory-acl-abuse
- active-directory-certificate-services
- active-directory-kerberos-attacks
- ai-ml-security
- android-pentesting-tricks
- anti-debugging-techniques
- api-auth-and-jwt-abuse
- api-authorization-and-bola
- api-recon-and-docs
- api-sec
- arbitrary-write-to-rce
- attack-surface-mapping
- auth-sec
- authbypass-authentication-flaws
- binary-protection-bypass
- browser-exploitation-v8
- business-logic-vuln
- business-logic-vulnerabilities
- classical-cipher-analysis
- clickjacking
- cmdi-command-injection
- code-obfuscation-deobfuscation
- container-escape-techniques
- cors-cross-origin-misconfiguration
- crlf-injection
- csp-bypass-advanced
- csrf-cross-site-request-forgery
- csv-formula-injection
- dangling-markup-injection
- defi-attack-patterns
- dependency-confusion
- deserialization-insecure
- dns-rebinding-attacks
- email-header-injection
- expression-language-injection
- file-access-vuln
- format-string-exploitation
- ghost-bits-cast-attack
- graphql-and-hidden-parameters
- hack
- hash-attack-techniques
- heap-exploitation
- http-host-header-attacks
- http-parameter-pollution
- http2-specific-attacks
- idor-broken-object-authorization
- injection-checking
- insecure-source-code-management
- ios-pentesting-tricks
- jndi-injection
- jwt-oauth-token-attacks
- kernel-exploitation
- kubernetes-pentesting
- lattice-crypto-attacks
- linux-lateral-movement
- linux-privilege-escalation
- linux-security-bypass
- llm-prompt-injection
- macos-process-injection
- macos-security-bypass
- memory-forensics-volatility
- mobile-ssl-pinning-bypass
- network-protocol-attacks
- nosql-injection
- ntlm-relay-coercion
- oauth-oidc-misconfiguration
- open-redirect
- path-traversal-lfi
- prototype-pollution
- prototype-pollution-advanced
- race-condition
- recon-and-methodology
- recon-for-sec
- request-smuggling
- reverse-shell-techniques
- rsa-attack-techniques
- saml-sso-assertion-attacks
- sandbox-escape-techniques
- smart-contract-vulnerabilities
- sqli-sql-injection
- ssrf-server-side-request-forgery
- ssti-server-side-template-injection
- stack-overflow-and-rop
- steganography-techniques
- subdomain-takeover
- symbolic-execution-tools
- symmetric-cipher-attacks
- traffic-analysis-pcap
- tunneling-and-pivoting
- type-juggling
- unauthorized-access-common-services
- upload-insecure-files
- vm-and-bytecode-reverse
- waf-bypass-techniques
- web-cache-deception
- websocket-security
- windows-av-evasion
- windows-lateral-movement
- windows-privilege-escalation
- xslt-injection
- xss-cross-site-scripting
- xxe-xml-external-entity

## 逐文件 sha256

| 文件 | 字节 | sha256 |
|---|---|---|
| `401-403-bypass-techniques/SKILL.md` | 10349 | `71212134e73c7f192947143114a1596c33c65f31b06912d10b05fc172accd6a4` |
| `active-directory-acl-abuse/BLOODHOUND_PATHS.md` | 7305 | `285eb5fdf7f283e10b4ad87c7f019c53b983c86c59c9d01fa038c3d954c2607e` |
| `active-directory-acl-abuse/SKILL.md` | 9622 | `0ac12347c7b2259397c1857b1ac103a9fb8ef3690be261e6d09fd06223122e95` |
| `active-directory-certificate-services/ADCS_ESC_MATRIX.md` | 7122 | `4dccf93b7a5a73b782b646fbb88e4724afc83382ba8d34838ff11dbdc43af793` |
| `active-directory-certificate-services/SKILL.md` | 10153 | `c065e6bf50063b9cee60daff576b9ce6659613fe670a5de764203a98a7e39648` |
| `active-directory-kerberos-attacks/KERBEROS_ATTACK_CHAINS.md` | 7380 | `32bd31082daa7ae56291acde2b1d59e1199c041c5b35c6c8da19f63926db1ed5` |
| `active-directory-kerberos-attacks/SKILL.md` | 10713 | `a9812725edef8bb4b6034e3984e14b75bd3e32711fc15e7dd5e5aefc6416f973` |
| `ai-ml-security/SKILL.md` | 16184 | `c0182081a9e54c647d7a383ec76e2bad128c72d8775698b2a909a10d51f037f8` |
| `android-pentesting-tricks/FRIDA_SCRIPTS.md` | 14101 | `30c1f8a154459a64c76789a4180fb3943b67447cae7ec5f315b2291ad2fb3cd7` |
| `android-pentesting-tricks/SKILL.md` | 12955 | `5e8575899292f25dae5309930475726ace46c1a8fa83176e4a3dedb8cc3f380c` |
| `anti-debugging-techniques/ANTI_DEBUG_MATRIX.md` | 9450 | `01a03c23b377af4bbd4af2d79b5cf3e87f78ba933b5e751e04976b215d9ce1a4` |
| `anti-debugging-techniques/SKILL.md` | 13911 | `4f26ae837d36e0632e65928132e740f1492fd189d75b69b5064689303a50e10a` |
| `api-auth-and-jwt-abuse/SKILL.md` | 2267 | `f77a15d45c313eea6c4851bec19eec4ffe577c651c425f71a466ac12b3d34734` |
| `api-authorization-and-bola/SKILL.md` | 1795 | `449db8e0e1fdb64f7045d7f44773814ce0947ef382236b740051f2d8d16ef8ba` |
| `api-recon-and-docs/SKILL.md` | 1823 | `eeb0dce2b9ed820e37d510d9e6d0d67b8a2972715fef5384d96a291340b4916a` |
| `api-sec/SKILL.md` | 2390 | `d3da8c0ed9b11b621cda769310d9dea451e635909fc4a8911fc298243d0a4bca` |
| `arbitrary-write-to-rce/SKILL.md` | 13105 | `e01c2f2b665d6e35d5f65dff573f2a1b244d0a2a9bc7a4184dcb3d70944278cf` |
| `attack-surface-mapping/SKILL.md` | 10448 | `b0acdfa1ec5c3af62be62b1e5df64669a4a9bd6c0b0e1baff31f509fb3e673be` |
| `attack-surface-mapping/SURFACE_PATTERNS.md` | 5846 | `af6428c42b90be12f47b15510bf78bcb2045d37885eedd8890e907ca9e09176f` |
| `auth-sec/SKILL.md` | 2362 | `f960753f76bfcb0dc7014a0214588308d7799c1ed34d9c17f98d594a3e2447ab` |
| `authbypass-authentication-flaws/SKILL.md` | 15177 | `e930a9b5079274300b8481bf6923b8e710dbadab8acb00a99d4691408ae40255` |
| `binary-protection-bypass/PROTECTION_BYPASS_MATRIX.md` | 7801 | `4208d7dc74e65bb9db2ff3aa640e09f8d890177b67ad54a2f3bc28fe2f1717fe` |
| `binary-protection-bypass/SKILL.md` | 12037 | `90765916f7a28235a1eedbdca97213422bf2228e1605cecfbd293e95b93de5b8` |
| `browser-exploitation-v8/SKILL.md` | 12459 | `47a589e8a3dd9540ac8fe95f75105cc53a5e2c6f5500689f5c97677c36a73538` |
| `browser-exploitation-v8/V8_EXPLOITATION_PATTERNS.md` | 9198 | `6c3d385e16c15e93c1323447160779a729780ccf94f98a736488fe999f577da2` |
| `business-logic-vuln/SKILL.md` | 1236 | `f03a613f2d373d4f959e57f1448b1f03fa8904e452346f3cfdd5047d1fc93ce2` |
| `business-logic-vulnerabilities/CHECKLIST.md` | 37158 | `0be1e179a4d1b8063fd7280a809890fb6fdd654ce99d7fb4a42d7c629a622c46` |
| `business-logic-vulnerabilities/METHODOLOGY.md` | 20717 | `bf98a9b32aafbd620fccd86780ad5be647b12b7aff908ded7ff569705c0041d3` |
| `business-logic-vulnerabilities/SCENARIOS.md` | 38149 | `56767aef514c7ae75656322dcc1ddea6c98eac39e2e41ceb1d48767599f48d87` |
| `business-logic-vulnerabilities/SKILL.md` | 31571 | `91eb8e5cc29c0c26bd1ba3945028d9fcf3124672d939040512e365a14b14da70` |
| `classical-cipher-analysis/SKILL.md` | 19665 | `8bfe313fd732d0b5722d43dd0ab250c34a44b418fc95049fc78a8e9da8f6812f` |
| `clickjacking/SKILL.md` | 5059 | `e8d576fea77ec24f32078e7d98d3edc0da8c55985867660bfbb67204a6655661` |
| `cmdi-command-injection/SKILL.md` | 19898 | `1f01c44613fb102543ecc5f04ebbb6e7f59174e714df9fa51b4c0b926e45556b` |
| `code-obfuscation-deobfuscation/SKILL.md` | 13817 | `ab19c3ed661da134584696532d16066186177a399f843cd30e5b6c268578aa42` |
| `container-escape-techniques/DOCKER_ESCAPE_CHAINS.md` | 9154 | `78c5aabb0942137a4dcdb4ac20b4f8f516b3803a765f0eac62f3eb2635b85534` |
| `container-escape-techniques/SKILL.md` | 9603 | `7ab2698347f00a9abdfb3e50bc758c71965fb4346fd5059c6a568d62de665cd2` |
| `cors-cross-origin-misconfiguration/SCENARIOS.md` | 5012 | `2b74b7d65c307bded667641403af83c047cc9c71db899286527efda756a4457b` |
| `cors-cross-origin-misconfiguration/SKILL.md` | 9629 | `2de7a95491bc5dca4b4fe52126c72b8231ff17bcdd8a5c75a1f32c2ea748b993` |
| `crlf-injection/SKILL.md` | 4871 | `03a3f55658d3d6f17c051764024dfec99074ec23d9a03983ddab5c470620634e` |
| `csp-bypass-advanced/SKILL.md` | 12594 | `55bf3a08e10f886b8947341f7f7303e28bd6a45e739bdf9c25d342befa6c6ca4` |
| `csrf-cross-site-request-forgery/SKILL.md` | 16781 | `b837b92b54fa30bdc0005a8bc462b06f62e6e6514fa3ed32ca052b0a3e4679eb` |
| `csv-formula-injection/SKILL.md` | 4539 | `f1218bcfcf193c7651b093441d0ac55d3db2c201450698020d32f20e0e8d554a` |
| `dangling-markup-injection/SKILL.md` | 13582 | `0fce78cc132da80e1ea1a706a5c2d34252fe9cfd4d2307d5831ec301193d4201` |
| `defi-attack-patterns/SKILL.md` | 13289 | `8b80984dea98a36548d1a7541263b5ba9dd0e32ebf37210c0ce304c31df8007c` |
| `dependency-confusion/SKILL.md` | 9723 | `8da1209f3125552d89ca62eb2b15e4482a947faeedd618c7eadc19168d9610c4` |
| `deserialization-insecure/JAVA_GADGET_CHAINS.md` | 18010 | `b4b4cf057d1a5672dc448dd7ff1cc7a9877822474be45d1c0dede07e6e8b328b` |
| `deserialization-insecure/SKILL.md` | 24635 | `4304aacd259c9debb48f8b88cd1d17c6eb686322636b669d11ccd53ee65c1039` |
| `dns-rebinding-attacks/SKILL.md` | 12364 | `a02b851102116f4a6be63ee0b4283e91f8c22676ca38fd199b82bee6a970efe8` |
| `email-header-injection/SKILL.md` | 10929 | `4fb9f4621eb6de060b9f2fd101fc25421028c67f5188834a1fd1b82ec8b6b7d0` |
| `expression-language-injection/SKILL.md` | 8244 | `dd96ba349b0809eb20db3bc6d5892efcc79e15d31fb15754c1fa429cf1926803` |
| `file-access-vuln/SKILL.md` | 1472 | `ad0f1bfd9440fe798e755bb1c09714c6837e9aa19d2184c0b584bfc8a5f9bc65` |
| `format-string-exploitation/SKILL.md` | 11243 | `62893048bdbf7620ff89936f74dcb926db98d3637dfa7091c52af833dd301d3b` |
| `ghost-bits-cast-attack/PAYLOAD_COOKBOOK.md` | 24488 | `25f8fe8914f931b1df3391f96de260122e4f362b6e7a87bbe717a44b72a06f6d` |
| `ghost-bits-cast-attack/SKILL.md` | 30693 | `d44fe2cace4e1fda858f91da8d619f734498b96336431df150224e85ac73f644` |
| `graphql-and-hidden-parameters/SKILL.md` | 1763 | `a8669e7777393f24fd8106a339e5ee35e0f8335bd6dd7a5a3d5b137039949df2` |
| `hack/BLUE_TEAM.md` | 5680 | `9556d19cf3a2c6297700c329998c2ed505236366802b7fbca934e1677c2b9fae` |
| `hack/CODE_AUDIT.md` | 5189 | `94ca1dfd688a923f40a2954fab5fbf307112ba21519a0f3d9611e4c562a24136` |
| `hack/EVIDENCE_REPORT.md` | 9332 | `8b44b143c51d3feb70f12da5be43c17d13fb25cbd2a1f26378ace5594d2b0882` |
| `hack/RED_TEAM.md` | 7260 | `f19ceb63c4ba35442b1082a0563e7b6d3e3a300910a46e4c0335355051c6cac7` |
| `hack/SKILL.md` | 18804 | `1c8f84aa236ee3e6e8cc45e9cd37f2473a0248cdf28f6c52561372c5ae6a1796` |
| `hack/SOURCE_LEAK.md` | 3429 | `753dde6426600a50acb7eb5fa9482ad186e32f132998eafd167beb2db61fd49a` |
| `hack/TEST_MATRIX.md` | 8233 | `d4000e2ab464c81160e785d4652241308f8dba321bd8b0d747636152b594b806` |
| `hash-attack-techniques/SKILL.md` | 14491 | `0a6177b6ab811f0fe7bc65d705e5836f7cf7438131d78df6324b4d04af06f9cd` |
| `heap-exploitation/HOUSE_OF_TECHNIQUES.md` | 9245 | `0da36822071653f8833f5f28efb57dd93b13f22aa1c6a32f2b309cd987650164` |
| `heap-exploitation/IO_FILE_EXPLOITATION.md` | 8858 | `1cb5eaef3e89c7594353d0b232fb99090352f7c9a4a66ef5c8c0125e1c841962` |
| `heap-exploitation/SKILL.md` | 9294 | `aa73ba2c7b9fd6af67ed7651787852acae5886914271fcbf6e4e12894ed13180` |
| `http-host-header-attacks/SKILL.md` | 11759 | `4c0e5b2b2e3aa47e1bb1b057cb7a1cd74c6944b926ec636c643d20c6bd5fe5dd` |
| `http-parameter-pollution/SKILL.md` | 6952 | `d456fea84782bf66b6666078c785cf2c332592833fbd3d82f8ebb1addbb9dc29` |
| `http2-specific-attacks/SKILL.md` | 12049 | `b02b678fe8e7941a558f6f1e73e153d56154dc66dd7e58d97036fea088ac6024` |
| `idor-broken-object-authorization/SKILL.md` | 10671 | `8e9370bf70d064ab2dc275a84ed56770422ccb740c932a81855390ed0dfbc7b0` |
| `injection-checking/EXTRA_INJECTION_TYPES.md` | 11716 | `5006eefced1cf8a02dcb48a2e6337294cb8f479ab3cf3bab64e6ea2601cba80e` |
| `injection-checking/SKILL.md` | 2277 | `5a6d03027213b94e681d8017987a2717bd796c685cd159c0b941f771f1fdc775` |
| `insecure-source-code-management/SKILL.md` | 5282 | `7e033f796ec82be1a62eab43506bb5ebb02f9dea1290711c64a3546b988fdcc6` |
| `ios-pentesting-tricks/IOS_RUNTIME_TRICKS.md` | 13035 | `5eb8ce899992c6f95cb652c735412130b924cf5e0d317b76034a34943070d0d9` |
| `ios-pentesting-tricks/SKILL.md` | 14375 | `4c13a666f3191b86fe66ccc0136809e0fbaaa800ce01fc0d1408e8d78333d742` |
| `jndi-injection/SKILL.md` | 8195 | `e392cd5b41d996f5ce188805786781b99cef74bdf56b9c4bb254d312048eb1b0` |
| `jwt-oauth-token-attacks/SKILL.md` | 9441 | `2a420f0f789b8e20a94a5e9505c61b687e1826853ca77c89005dc602a5752983` |
| `kernel-exploitation/KERNEL_HEAP_TECHNIQUES.md` | 10434 | `7fe2ae31d9aa092cfb3d2c16538aba6c7d9859681a0cfe7794aa5f6a3a0b8425` |
| `kernel-exploitation/KERNEL_MITIGATION_BYPASS.md` | 8583 | `9b114f7e92fcaeb25f85f99f156476b80bf1f02291338952da9c48d22b6dafda` |
| `kernel-exploitation/SKILL.md` | 11595 | `9f5deef00930f584530634caa62ed87eaf183334bc19783356cefab5c68a0ecb` |
| `kubernetes-pentesting/SKILL.md` | 12617 | `f3e32e45461101cd8d2f4ea81bc725fba924fb24cf24f2fcd77c79e8e8f7c0ce` |
| `lattice-crypto-attacks/SKILL.md` | 14232 | `5d548bccb6d81b26ec93af2d5d2fcf566cb33971467fc3df1d8074030d3fcc5d` |
| `linux-lateral-movement/SKILL.md` | 11239 | `24f79f9637f06dac6e99c0b78289ffb753224b0c47c38323af5dbb7db867cf1e` |
| `linux-privilege-escalation/KERNEL_EXPLOITS_CHECKLIST.md` | 9596 | `b610759dedf3ab8c7b8c81d9e560870d5d71566c8886b1d67a8100411dced051` |
| `linux-privilege-escalation/SKILL.md` | 10641 | `dd8a2d397b5dc47f90204b4a816b97e817fa8f1dcfe508edfac0f6a63d033241` |
| `linux-privilege-escalation/SUID_CAPABILITIES_TRICKS.md` | 9769 | `1ca451e78adb46e94f182a444417efadd1fe410aa440076a1119b63db2c1ac28` |
| `linux-security-bypass/SKILL.md` | 10739 | `e74f4f5288328242052b813e430bac032643ff8276cb6898a7fdca12a463b6a1` |
| `llm-prompt-injection/JAILBREAK_PATTERNS.md` | 9883 | `3713405029c3168d8b751ff8508050c1dc4d7b1d892a1031cfc25d520fcc4b11` |
| `llm-prompt-injection/SKILL.md` | 13052 | `f145e6ba1d394c91f69d5ce0a23cf49617a9b5bdbee29ffde848b05a265abbad` |
| `macos-process-injection/DYLIB_XPC_TECHNIQUES.md` | 11316 | `aeb2b82938b0bf42ef7a332d02e29ae17165cf737f890222ed138c0e4bb6073b` |
| `macos-process-injection/SKILL.md` | 13370 | `117045a93bf2202a0383b0c718ed924d9118686eebdf371486d82e049d2211ed` |
| `macos-security-bypass/SKILL.md` | 13579 | `28b2f8334fd76e294783dc2e8c44603d1156c8d9519c2a7e86e0e8d03f8b88d7` |
| `macos-security-bypass/TCC_BYPASS_MATRIX.md` | 8415 | `651d32cd5063e34e7129f02e9b8844bb715659491a171065dac9b198731cc313` |
| `memory-forensics-volatility/SKILL.md` | 10168 | `1a31f124ee8e2000105ffd53b66231c75d17cf2d4258ba44301d52377849e0d0` |
| `memory-forensics-volatility/VOLATILITY_CHEATSHEET.md` | 6443 | `3bb415c9a64ba04e6b90cffc1e17fdf89e8cc95173782d8172e0309a707675db` |
| `mobile-ssl-pinning-bypass/SKILL.md` | 18859 | `fc6a154d40be0e64d82e6bd663aaed8a209ae0cca2f6f070d56fae00d1af2e06` |
| `network-protocol-attacks/NAME_RESOLUTION_POISONING.md` | 6431 | `a18f634a9bf6664fc4d2b3e8afe8e398c0b366165d3e2e7487a6d43302ea105c` |
| `network-protocol-attacks/SKILL.md` | 9705 | `332e60484c9b02b47006ef5ba325e4b2168a04c83006289b7421c8ab3eb15449` |
| `nosql-injection/SKILL.md` | 9061 | `8008a8e28dfe3f265513e7919f9c1fef4f38a7e13df750da95055d6f608ebe3d` |
| `ntlm-relay-coercion/COERCION_METHODS.md` | 7546 | `6a2528446d25d32390ed55416f58fbb1483e21df589920a012cd20ee4d577ac2` |
| `ntlm-relay-coercion/SKILL.md` | 8968 | `ef1cddcca318f3a2439d97bdcd4429cc615287b4058ef8ba4513a7b6cb5aa919` |
| `oauth-oidc-misconfiguration/SKILL.md` | 2322 | `558df7a21e84a306940f577834314e49e13f7e31ba67ed4936e533007a0e53e8` |
| `open-redirect/SKILL.md` | 11522 | `ff08ad872fa5d3ee6de92d53bfc5164769bbe8204aaafa3d6d9226288ef825bc` |
| `path-traversal-lfi/SKILL.md` | 24562 | `bf001edf437e0435636fd358a3aca71c2b8e6805816f983b0aadba5fd68ce837` |
| `prototype-pollution-advanced/KNOWN_GADGETS.md` | 9604 | `18fb6cb4785c64ade1ebc54c71d765b32d2040b7097fe3d2a35c6fe501265d6f` |
| `prototype-pollution-advanced/SKILL.md` | 11531 | `10b2f3c1981835627242d39d5128040c5923d5f9b86d621d5d71c8fc1a1a05a6` |
| `prototype-pollution/SKILL.md` | 8994 | `6f003280f4c56da1ddd381a9ab9ad776dacc2c1bebd23565ed9c8fb77b34a5ec` |
| `race-condition/SKILL.md` | 21618 | `2fc1e1623968b1bf697c30007fcd4793ded8805b6af06b846ca616e897d616bd` |
| `recon-and-methodology/SKILL.md` | 12225 | `e2536d18ddb0aa50676e3c3c30722ad029807216305861ba7c8221454ac80f35` |
| `recon-for-sec/SKILL.md` | 1561 | `1602ac0ff01f09ae8c4f0fabc60b41ccd9adc4da183de724b88feb8256d529af` |
| `request-smuggling/H2_SMUGGLING_VARIANTS.md` | 15513 | `ce5f555d4a60d4275d46e575597ebbf300434ad54a1df978f832f94a320c754f` |
| `request-smuggling/SKILL.md` | 14765 | `6469b8e00d95f2dc4862d1d6def6276f5743f3ba99a46f777b856567e4550341` |
| `reverse-shell-techniques/SHELL_CHEATSHEET.md` | 6263 | `7809ec19b60d4bae3d609ffabedebf8b58277ce27d159c9f862686ff9faf5942` |
| `reverse-shell-techniques/SKILL.md` | 8997 | `443ec805225a72efbbb55bdeaea7416a652394059bbf15c0b6994be53dfe2995` |
| `rsa-attack-techniques/RSA_ATTACK_CATALOG.md` | 10867 | `3277cea958ced3051e1d7cfcf2ee8c232611d299b387a857d683510036d1515d` |
| `rsa-attack-techniques/SKILL.md` | 12000 | `33917f91cf9ae4f0893dd6b9b701e85a51cc29280b4ca8da92894cf4017f0992` |
| `saml-sso-assertion-attacks/SKILL.md` | 2000 | `f8c00817762bdc9f4fc399ac20d263c6753ace147c37eb4513ca20c4203604df` |
| `sandbox-escape-techniques/PYTHON_SANDBOX_ESCAPE.md` | 9952 | `f00ec888833920e125133f45d5c4f6a1b696456afa8568b47157b1c020c32b20` |
| `sandbox-escape-techniques/SECCOMP_BYPASS.md` | 10036 | `7b292b5006b1677cf31eaf3a34cff38455a7d88e951fb15b97c1bf7433e7275b` |
| `sandbox-escape-techniques/SKILL.md` | 9431 | `ea0ddc8359cfbac302ae5df3dc4c49066e787783bce3a111326ef637abf08119` |
| `smart-contract-vulnerabilities/SKILL.md` | 12436 | `58641f7bcd78263edc7892b2bc21c0199a9b4473953eee370c989c1b136568b0` |
| `smart-contract-vulnerabilities/SOLIDITY_VULN_PATTERNS.md` | 11693 | `27061014c65693866241caf705c9ad69a05fe4c59b9a61d5c6987dc3a964d3ff` |
| `sqli-sql-injection/SCENARIOS.md` | 14924 | `b0c6d49a2398356f29f4a02441db4b326ce34ecb3470fa23e8b32ffce46ef630` |
| `sqli-sql-injection/SKILL.md` | 15455 | `35e31bc52adebb1e9b42bdff0ed002703d2c6bfe30a560d833bea2191c2b570d` |
| `sqli-sql-injection/SQLMAP_ADVANCED.md` | 17939 | `9e37dc1a05528fdfd8070cbde8e17f79f701fa6d702c731ae5a2d305ded50da3` |
| `ssrf-server-side-request-forgery/SCENARIOS.md` | 7458 | `97e1f727ca99be0f8b405e716b3779a190d215a87020bd226d7b782bb697176b` |
| `ssrf-server-side-request-forgery/SKILL.md` | 11349 | `c3502de5ddbe5dce06d8c78986667813aec2239158b94dea3195775427063c2f` |
| `ssrf-server-side-request-forgery/URL_PARSER_TRICKS.md` | 20891 | `bcf54456238f45693a041cc84679667bc31cd44e18389f124901e3d7a146250e` |
| `ssti-server-side-template-injection/ENGINE_PAYLOADS.md` | 10457 | `14bfd0c0a01a73a603ff962c44b9f17f75101dcb3dd2e330609b0ac51effa77b` |
| `ssti-server-side-template-injection/SCENARIOS.md` | 9291 | `e53625cdf8992b36af65f1d3088e612dc4f11b626296e63c25f460bcebcffc56` |
| `ssti-server-side-template-injection/SKILL.md` | 11672 | `f03a7bd241d78029b1ac660513c72269141f4e8ecf97b8c534484b4fb266a789` |
| `stack-overflow-and-rop/ROP_ADVANCED_TECHNIQUES.md` | 8963 | `9a2c2fc6e54cd9b31ae7fb8c85db62cfaf7895f16d72f7a2e2054b65bd328258` |
| `stack-overflow-and-rop/SKILL.md` | 11185 | `f915394bc7aa096771f2f6d91aef09f705414f3c6376a7e2083de38b6eead0c7` |
| `steganography-techniques/SKILL.md` | 11016 | `6a12e4aa790c50ad4a2172e3de9666b25dc08395aec710cfade98a75af13d51f` |
| `steganography-techniques/STEGO_TOOLS_GUIDE.md` | 6646 | `553a27fd9559248292650b4a71221cc33749af5cd83432681a20cbecbfb6d378` |
| `subdomain-takeover/SKILL.md` | 10857 | `cc79ff339a65b20a8c75dc6a18b8c0e5c4f807df338b9c06c7f928fa8f0a0ea3` |
| `symbolic-execution-tools/ANGR_COOKBOOK.md` | 11155 | `28462261af9f254f729ee469f8c3aab85417c5c10246a66922c8f18edb0d3cbd` |
| `symbolic-execution-tools/SKILL.md` | 12398 | `cc2de553d2f1037b5d096e7eb7ec0554b23f3cc5d493daf6a514ee53dfbab75b` |
| `symmetric-cipher-attacks/BLOCK_CIPHER_ATTACKS.md` | 10785 | `22d158af2feec0488bc5a32a5ba1d1716dd51447e44e38abbbe8c7d7de4cac46` |
| `symmetric-cipher-attacks/SKILL.md` | 14622 | `892f990cf51ff722dad68050219b55086a60e7085ff6d4ad191003f8fcc94d24` |
| `traffic-analysis-pcap/SKILL.md` | 11821 | `2bc48c779df9e6173da753f9ed9d9251297bbf61d27cab8aa7792341c5b669c0` |
| `tunneling-and-pivoting/SKILL.md` | 9322 | `d3e413765f2dac9f5d770f61ab3d5459746fa55660f8431497ab32b7ecd783e5` |
| `type-juggling/SKILL.md` | 11701 | `b8da531733cb205c89b73599229c83ffa7f0aa4e49cd8a02347402e4f3962a18` |
| `unauthorized-access-common-services/PORT_SERVICE_MATRIX.md` | 8315 | `82973262a013ebbfebdbd8015516e7cd38ecf8faf84a7498f04fc48aee12d3b0` |
| `unauthorized-access-common-services/SKILL.md` | 10045 | `cdfdc548c25709265857679d2f55aa003da426e186fe31a7652e394d77f43250` |
| `upload-insecure-files/SCENARIOS.md` | 4047 | `14da1d123b8f39ec784612279594a25a04566bacd35c14bdbaebda0096bbdaa3` |
| `upload-insecure-files/SKILL.md` | 18279 | `543343d08d493ab33a3569fce20ff950ffaf8953e9cafd630a1ddf9fd01f78e8` |
| `vm-and-bytecode-reverse/SKILL.md` | 14951 | `4da387769cea8a3c17ba2fa919771c24d122cc52eb58be3e95e666e4916886b1` |
| `waf-bypass-techniques/SKILL.md` | 10828 | `28544c354da1c57a059d67b18ca95585793506c3e85f98ab6d4694b78eb3d6fc` |
| `waf-bypass-techniques/WAF_PRODUCT_MATRIX.md` | 9911 | `cce78f77b2d642ff79d648a178cf9a4466003ef10881eee21fb999ea3abdf8e6` |
| `web-cache-deception/CACHE_POISONING_TECHNIQUES.md` | 18104 | `7c1666b9211c94cb833ce20b38ea6f8395f0cad02e7bcc217b4e764fddec2ed3` |
| `web-cache-deception/SKILL.md` | 6693 | `5fce05f5c8b8cc1047ef1563e86ca7c738007f183fb4d57475724de8ef3a48df` |
| `websocket-security/SKILL.md` | 14098 | `bf3c69684d43b6d396c72aa7bcec9eb0fb3665efbdc7ddd6309f215602b66ff7` |
| `windows-av-evasion/AMSI_BYPASS_TECHNIQUES.md` | 8939 | `7de126bf53814963a39ed3e3b754e39098072c5e30fea63c2b61dba1e883d4fc` |
| `windows-av-evasion/SKILL.md` | 11832 | `86506b6e5bf2b6d49b14e0b6c5804ab628fc56f153b12173e2993e5798402c97` |
| `windows-lateral-movement/CREDENTIAL_DUMPING.md` | 8751 | `56d14fce3f86c32bd5b4391c4c8777a0184eaaa1969c60b457b74d6c9ac9a2b9` |
| `windows-lateral-movement/SKILL.md` | 10137 | `44928f55a021dad2ffbf939695853b8f26ebdc7f7699924f35e7bd15fcb96c96` |
| `windows-privilege-escalation/SKILL.md` | 10789 | `f9a84405529a5921861e603c917dc079fa473af3ba113afbb6710c53d6b310ab` |
| `windows-privilege-escalation/TOKEN_POTATO_TRICKS.md` | 7366 | `1468247363b3b64f172ce8b3c9adb3f261c583130b92758214fdedc2c2a958e4` |
| `windows-privilege-escalation/UAC_BYPASS_METHODS.md` | 8394 | `97aec6e0a775fb7abd8897c3f7c089c63c9068ab306b2c0082821c7d8e3f720f` |
| `xslt-injection/SKILL.md` | 10407 | `97b26d8032a27c357e1cad6275d7bfa317b2f12e84cd7b5a18fb48245d52cda1` |
| `xss-cross-site-scripting/ADVANCED_XSS_TRICKS.md` | 8959 | `d488362c98d410db05682b299bbb8e93a7631b9a25987633c72427b2edebcacb` |
| `xss-cross-site-scripting/SCENARIOS.md` | 8736 | `9b97464620321060d64149f434a9cbfa3823ed3b8a0855373ff71534ab47e774` |
| `xss-cross-site-scripting/SKILL.md` | 13420 | `7ff26b11d7ef321d7f1863ce7c2d2cba90b1b43c09c9054916abcd2ae631aebe` |
| `xxe-xml-external-entity/SCENARIOS.md` | 3046 | `971911a3ff4fc29691c7eecb426a2bc81f0190071990402cc0c3636848d4538f` |
| `xxe-xml-external-entity/SKILL.md` | 16250 | `3be824e642747875a04b24a6efb11f0f45f40900180ca80a30f9a7d831622cd7` |
