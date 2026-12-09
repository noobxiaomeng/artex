#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scan_hardcoded.py 的定向单测（纯标准库 unittest）。

    python3 -I -m unittest discover -s skills/web-fingerprint-fofa -p 'test_*.py'

覆盖 group2_base64 的几处缺陷：
  - 含 '/' 的真实中文 base64 不再被「路径样式」分支整条丢弃（k2）；
  - 带 -/_ 的 base64url 中文串能检出来（k3）；
  - 放宽正则后进来的 UUID / kebab / snake / webpack hash 不会被 gb18030 解成
    「乱码伪中文」而误报（k3 的回归）；
  - GBK(gb18030) 编码的真实中文串（含 '/'、含 '/'+'=' 等）仍能检出（k2 的回归）；
  - 纯路径样式候选（无 '+'/'='）里 CJK 混 ASCII、全角标点、'·' 的 GBK 中文串仍能
    检出（k2）；
  - GBK 专有汉字（龘 / 喆 昇 堃 犇 玥 珺 赟 垚）与 ©®™ 的真实版权串要能检出，而随机
    字节撞出的「整串生僻字」假中文仍被拒（k2 第 3 轮 mustFix）。
"""
import base64
import importlib.util
import os
import re
import unittest

_PATH = os.path.join(os.path.dirname(__file__), "scan_hardcoded.py")
_spec = importlib.util.spec_from_file_location("scan_hardcoded", _PATH)
sh = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sh)


# 一个 base64 里含 '/'、且整串只由 [\w\-./] 组成的真实中文串（版权/署名样式）。
CJK_SLASH_B64 = "wqnmn5Dmn5Dkv6Hmga/np5HmioDmnInpmZDlhazlj7gg5oqA5pyv5pSv5oyB"
CJK_SLASH_TEXT = "©某某信息科技有限公司 技术支持"


class TestBase64ContainsSlash(unittest.TestCase):
    """k2：含 '/' 的中文 base64 不能被 plausible() 整条丢掉。"""

    def test_slash_chinese_base64_is_detected(self):
        # 前置：确认这个样本确实含 '/' 且是路径样式字符集（否则这条用例没测到点子上）。
        self.assertIn("/", CJK_SLASH_B64)
        self.assertIsNotNone(re.fullmatch(r"[\w\-./]+", CJK_SLASH_B64))
        found = sh.group2_base64('var s="%s";' % CJK_SLASH_B64)
        decoded = [t for _, t in found]
        self.assertIn(CJK_SLASH_TEXT, decoded)

    def test_plain_english_base64_not_reported(self):
        eng = base64.b64encode(b"hello world this is a plain english string").decode()
        self.assertEqual(sh.group2_base64('"%s"' % eng), [])

    def test_path_style_base64_not_reported_as_chinese(self):
        # 路径样式串的 base64 解不出中文，仍应被 cjk>=2 / ratio 挡住。
        pathlike = base64.b64encode(b"/static/js/app.abcdef.1234567890.chunk.js").decode()
        self.assertEqual(sh.group2_base64('"%s"' % pathlike), [])


class TestBase64UrlDetection(unittest.TestCase):
    """k3：带 -/_ 的 base64url 中文串（正则不含 -/_ 时整条进不来）要能检出。"""

    def _sample(self):
        text = "版权归某某网络科技有限公司所有"
        u = base64.urlsafe_b64encode(text.encode()).decode()
        self.assertTrue(("-" in u) or ("_" in u), "样本必须是 base64url（含 -/_）")
        return u, text

    def test_base64url_chinese_is_detected(self):
        u, text = self._sample()
        found = sh.group2_base64('var s="%s";' % u)
        self.assertIn(text, [t for _, t in found])

    def test_no_crash_on_urlsafe_validation(self):
        # 旧代码对 urlsafe_b64decode 传 validate=True 会抛 TypeError 被吞，串就消失了。
        u, _ = self._sample()
        # group2_base64 不应抛异常，且应返回结果。
        self.assertTrue(sh.group2_base64('"%s"' % u))


class TestIdentifiersNotReportedAsChinese(unittest.TestCase):
    """k3 放宽正则后 [A-Za-z0-9+/_-]{24,} 会把 UUID / kebab / snake 标识符也收进来。

    这些串没有 '+' 也没有 '='，属于「纯路径样式 token」，只允许 UTF-8 严格解码；
    若对它们回退 gb18030，gb18030 会把随机字节解成「乱码伪中文」而整片误报。
    """

    def test_uuid_not_reported(self):
        self.assertEqual(sh.group2_base64('var id="08f0ebd4-950c-ddd9-ce97-b5bdf073eed1";'), [])

    def test_uuid_shaped_hex_dash_token_not_reported(self):
        # 只由 [0-9a-f-] 组成的 UUID 形状 token 走 gb18030 回退时，会有一小部分撞出
        # 常用字占比够高的「假中文」。plausible() 的十六进制/UUID 判据必须把它整类挡掉。
        for u in ("5e4809f2-8a05-9582-de93-8bd02847ce3e",
                  "c4334fdd-0888-7102-6c71-2dc5a1a06f1d"):
            with self.subTest(uuid=u):
                self.assertEqual(sh.group2_base64('var s="%s";' % u), [],
                                 "UUID 形状的十六进制串不能当成 base64 中文串报出")

    def test_kebab_case_class_not_reported(self):
        self.assertEqual(sh.group2_base64('class="modal-user-user-modal-chart-89fc3d95"'), [])

    def test_snake_case_key_not_reported(self):
        self.assertEqual(sh.group2_base64('cfg={"settings_profile_chart_modal_e18809f5":1}'), [])

    def test_webpack_hash_not_reported(self):
        self.assertEqual(sh.group2_base64('var h="c2168_c--bb77-_06513a42339a286a8";'), [])


class TestGb18030ChineseBase64(unittest.TestCase):
    """k2：GBK(gb18030) 编码的真实中文版权/署名串，base64 里常含 '/' 与 '+'，必须仍能检出。

    上一轮把「含 '/' 的候选」一律降成 UTF-8 only，导致这类串整类漏检；正确判据是只看
    候选本身是不是纯路径样式 token（含 '+' 或 '=' 的都不是）。
    """

    CASES = [
        # base64 含 '/'、带 '=' 填充
        ("sObIqMv509DEs8SzzfjC57/GvLzT0M/euavLvg==", "版权所有某某网络科技有限公司"),
        # base64 含 '/' 与 '+'、无填充
        ("sObIqLnpxLPEs834wue/xry809DP3rmry77L+dPQ", "版权归某某网络科技有限公司所有"),
        # base64 含 '/'、'+' 与 '=' 填充
        ("xLPEs7/GvLzT0M/euavLvrDmyKjL+dPQILGjwfTSu8fQyKjA+w==",
         "某某科技有限公司版权所有 保留一切权利"),
    ]

    def test_gb18030_chinese_base64_is_detected(self):
        for cand, text in self.CASES:
            with self.subTest(cand=cand[:16]):
                self.assertIn("/", cand, "样本必须含 '/'（否则测不到 k2 的漏检点）")
                found = sh.group2_base64('var s="%s";' % cand)
                self.assertIn(text, [t for _, t in found])

    def test_path_style_gb18030_chinese_is_detected(self):
        # 连「纯路径样式」的 GBK 中文串也要能检出：这条闸只要求解出的串像中文，
        # 不是把整类候选的 gb18030 回退关掉。
        cand = "z6LIqLDmvLzEs8/ev8a8vMiovLzK9cLn"
        self.assertIsNotNone(re.fullmatch(r"[\w\-./]+", cand))
        blob = base64.b64decode(cand, altchars=b"-_", validate=True)
        with self.assertRaises(UnicodeDecodeError):
            blob.decode("utf-8")
        self.assertIn(blob.decode("gb18030"), [t for _, t in sh.group2_base64('var s="%s";' % cand)])

    def test_samples_are_gb18030_only(self):
        # 前置：这些样本在 UTF-8 下解不出来，检出只能来自 gb18030 回退。
        for cand, _ in self.CASES:
            blob = base64.b64decode(cand, altchars=b"-_", validate=True)
            with self.assertRaises(UnicodeDecodeError):
                blob.decode("utf-8")
            self.assertIsNotNone(blob.decode("gb18030"))


class TestPathStyleMixedChineseBase64(unittest.TestCase):
    """k2：候选本身是纯路径样式（无 '+'、无 '='）的 GBK 中文版权/署名串也要能检出。

    上一轮为压住路径样式 token 的 gb18030 误报，加了一道「解出的串只由汉字/中文标点/
    空白组成且整串能在 GB2312 复编码」的闸。它把「CJK 混 ASCII（Copyright/ICP 号）、
    全角标点、'·'、GBK 专有汉字」的真实中文串整类漏检——这类串 base2 都能检出，是行为
    回退。闸门应按字符判：常用字/ASCII/全角标点放行，只有 GBK 专有生僻字（随机字节撞出
    来的假中文）才拒。
    """

    CASES = [
        # 无 '/'、无 '+'、无 '='，纯路径样式；CJK 混 ASCII 字母数字
        ("Q29weXJpZ2h0IDIwMjQgxLPEs7mry74gsaPB9NK7x9DIqMD7",
         "Copyright 2024 某某公司 保留一切权利"),
        # 纯路径样式；CJK 混 ASCII 的 ICP 备案号
        ("y77Lvsv5IL6pSUNQsbg3OTQ2Nzk2MrrF", "司司所 京ICP备79467962号"),
        # 纯路径样式；含 '·'（U+00B7，不在旧白名单也不在 GB2312 里）
        ("sObIqMv509ChpLK7tcPXqtTY", "版权所有·不得转载"),
    ]

    def test_mixed_ascii_chinese_is_detected(self):
        for cand, text in self.CASES:
            with self.subTest(cand=cand[:16]):
                self.assertIsNotNone(re.fullmatch(r"[\w\-./]+", cand),
                                     "样本必须是纯路径样式（否则测不到这一支）")
                self.assertNotIn("+", cand)
                self.assertNotIn("=", cand)
                blob = base64.b64decode(cand + "=" * (-len(cand) % 4),
                                        altchars=b"-_", validate=True)
                with self.assertRaises(UnicodeDecodeError):
                    blob.decode("utf-8")
                self.assertEqual(blob.decode("gb18030"), text)
                self.assertIn(text, [t for _, t in sh.group2_base64('var s="%s";' % cand)])

    def test_random_byte_garbage_still_rejected(self):
        # 闸门仍要挡住随机字节撞出来的「假中文」：这类串几乎全是生僻字、常用字占比极低。
        # 反例用随机字节解出来的真乱码（不能拿真实人名/公司名会出现的 GBK 专有字当反例——
        # 那些是必须检出的真实中文，见 TestGbkOnlyHanziRecall）。
        garbage_cases = [
            ("vJ3PkfDEqmCyhNXqMjpoiKGFppJAP7HQ", "紳蠎鹉猔矂贞2:h垺叇扏?毙"),
            ("NHW1lZVvxs3CZ21fcpPbfcSNs9A42uE", "4u禃昽仆耮m_r撣}膷承8卺"),
            ("USEhMO3kbFs5MJ7fu6yYaiR56XfQbrNX", "Q!!0礓l[90炦滑榡$y閣衝砏"),
        ]
        for cand, text in garbage_cases:
            with self.subTest(cand=cand[:12]):
                blob = base64.b64decode(cand + "=" * (-len(cand) % 4), altchars=b"-_", validate=True)
                self.assertEqual(blob.decode("gb18030"), text)
                self.assertFalse(sh._chinese_like(text), "随机字节撞出的假中文应被拒")
                self.assertEqual(sh.group2_base64('var s="%s";' % cand), [],
                                 "随机字节解出的假中文不能被当成 base64 中文串报出")
        # 整串都是 GBK 生僻字（连常用字都没有）也拒。
        self.assertFalse(sh._chinese_like("龘彫鑠齡齢"))
        self.assertTrue(sh._chinese_like("Copyright 2024 某某公司 保留一切权利"))
        self.assertTrue(sh._chinese_like("司司所 京ICP备79467962号"))
        self.assertTrue(sh._chinese_like("版权所有·不得转载"))


class TestGbkOnlyHanziRecall(unittest.TestCase):
    """k2（第 3 轮 mustFix）：GBK 专有汉字与 ©®™ 的真实版权/署名串不能被整类漏检。

    第 3 轮把判据写成「每个汉字都要能在 GB2312 复编码」，于是 GBK 专有字（人名/公司名
    常用的 喆 昇 堃 犇 玥 珺 赟 垚，以及 龘）逐字抛异常即整串拒；标点白名单又漏了
    ©®™（gb18030 能编码、gbk/gb2312 不能），最常见的「版权所有©…」也漏。这些串 base2
    都能检出，是行为回退。正确判据：汉字必须在 GBK 里（挡住 gb18030 扩展区的假中文），
    但允许其中一部分是 GBK 专有字——真实中文串以常用字为主，随机字节解出的乱码不是。
    """

    CASES = [
        # GBK 专有汉字（龘 U+9F98）
        ("sObIqMv509ChpP2TsaPB9NK7x9DIqMD7", "版权所有·龘保留一切权利"),
        ("sObIqMv509D9k7y8yvXWp7PW", "版权所有龘技术支持"),
        # 人名/公司名常用的 GBK 专有字
        ("hrTKoqGksaPB9NK7x9DIqMD7", "喆盛·保留一切权利"),
        ("lU6076GksaPB9NK7x9DIqMD7", "昇达·保留一切权利"),
        ("iNLT7qGksaPB9NK7x9DIqMD7", "堃宇·保留一切权利"),
        ("oMSz26GksaPB9NK7x9DIqMD7", "犇驰·保留一切权利"),
        ("q2i7qqGksaPB9NK7x9DIqMD7", "玥华·保留一切权利"),
        ("rELUw6GksaPB9NK7x9DIqMD7", "珺悦·保留一切权利"),
        ("2lO076GksaPB9NK7x9DIqMD7", "赟达·保留一切权利"),
        ("iJD2zqGksaPB9NK7x9DIqMD7", "垚鑫·保留一切权利"),
        # © ® ™ 在 gb18030 里可编码、gbk/gb2312 不能
        ("sObIqMv509CBMIQ4saPB9NK7x9DIqMD7", "版权所有©保留一切权利"),
        ("sObIqMv509CBMIUzsaPB9NK7x9DIqMD7", "版权所有®保留一切权利"),
        ("sObIqMv509CBNr40saPB9NK7x9DIqMD7", "版权所有™保留一切权利"),
    ]

    def test_gbk_only_hanzi_and_symbols_are_detected(self):
        for cand, text in self.CASES:
            with self.subTest(text=text):
                # 前置：样本必须走「路径样式 + gb18030 回退」这一支，否则测不到漏检点。
                self.assertIsNotNone(re.fullmatch(r"[\w\-./]+", cand))
                self.assertNotIn("+", cand)
                self.assertNotIn("=", cand)
                blob = base64.b64decode(cand + "=" * (-len(cand) % 4),
                                        altchars=b"-_", validate=True)
                with self.assertRaises(UnicodeDecodeError):
                    blob.decode("utf-8")
                self.assertEqual(blob.decode("gb18030"), text)
                self.assertIn(text, [t for _, t in sh.group2_base64('var s="%s";' % cand)])

    def test_gbk_only_hanzi_passes_the_gate(self):
        # 判据本身：GBK 专有字组成的真实版权串要放行，而不是被当成「假中文」。
        for _, text in self.CASES:
            with self.subTest(text=text):
                self.assertTrue(sh._chinese_like(text))

    def test_mostly_rare_hanzi_name_is_detected(self):
        # 连续多个 GBK 专有字组成的公司名（真实存在，如「珺悦玥华喆盛科技有限公司」）也要检出；
        # 只要串里仍以常用字为主，不能因为专有字占比高就整类丢掉。
        # 样本都取「无 '=' 填充、无 '+'」的纯路径样式候选，保证不被 4 字符对齐截断干扰。
        cases = [
            ("犇堃作信饰软保留一切权利", "oMSI0tf30MXKzsjtsaPB9NK7x9DIqMD7"),
            ("龘犇中网心工版司装保留一切权利", "/ZOgxNbQzfjQxLmksObLvtewsaPB9NK7x9DIqMD7"),
        ]
        for text, cand in cases:
            with self.subTest(text=text):
                self.assertEqual(base64.b64decode(cand + "=" * (-len(cand) % 4),
                                                   altchars=b"-_", validate=True).decode("gb18030"),
                                 text)
                self.assertTrue(sh._chinese_like(text))
                self.assertIn(text, [t for _, t in sh.group2_base64('var s="%s";' % cand)])


if __name__ == "__main__":
    unittest.main()
