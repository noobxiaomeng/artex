#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ida_cli.py — IDA 无头分析（idalib），供 ARTEX agent 通过自定义工具调用。

必须用 IDA 自带的 Python 解释器运行（含 idapro 模块）：
    F:/ida93sp2/python311/python.exe

用法：
    <ida-python> ida_cli.py <binary> [--funcs] [--decompile FUNC] [--strings N]
                            [--xrefs ADDR] [--imports] [--all]

输出：先打 ===IDA_JSON=== 标记，再输出 JSON（前面可能混入 IDA 插件横幅，
agent 应按标记切分）。

设计要点：
  - 每次调用独立开库 → 可重复、可并发、无状态残留
  - open_database(path, True) 用临时库，关闭即丢弃，不会在目标旁生成 .i64
  - 所有异常转成 JSON 错误输出，不让 agent 看到 traceback
"""

import argparse
import json
import os
import sys
import traceback

MARKER = "===IDA_JSON==="


def emit(payload):
    """输出结果：标记 + JSON，供上层脚本切分。"""
    print(MARKER, flush=True)
    print(json.dumps(payload, ensure_ascii=False, indent=1), flush=True)


def fail(msg, **extra):
    payload = {"ok": False, "error": str(msg)}
    payload.update(extra)
    emit(payload)
    sys.exit(0)  # 用 0 退出：错误信息已在 JSON 里，避免上层把非零码当崩溃


def _export_patched(src_path, out_path, patches):
    """把打了补丁的字节导出为新文件（不碰原文件）。

    patches: [{"ea": int, "after": bytes}, ...]

    实现：按 PE 头解析段表，把「虚拟地址」换算成「文件偏移」后逐段回写。
    这样不依赖 IDA 版本的导出 API（各版本函数名不一致，实测 9.3 只有
    ida_loader.save_database，没有 save_binary_file）。
    """
    import shutil
    import struct

    shutil.copyfile(src_path, out_path)

    with open(out_path, "r+b") as f:
        f.seek(0)
        head = f.read(0x400)
        if len(head) < 0x40 or head[:2] != b"MZ":
            raise RuntimeError("不是 PE 文件（缺 MZ 头）")
        e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
        if e_lfanew + 24 > len(head) or head[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            raise RuntimeError("不是 PE 文件（缺 PE 签名）")

        coff = e_lfanew + 4
        nsec = struct.unpack_from("<H", head, coff + 2)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", head, opt)[0]
        # PE32+ (0x20b) 的 ImageBase 在 +24（8 字节）；PE32 (0x10b) 在 +28（4 字节）
        if magic == 0x20B:
            image_base = struct.unpack_from("<Q", head, opt + 24)[0]
            sec_off = opt + 240
        else:
            image_base = struct.unpack_from("<I", head, opt + 28)[0]
            sec_off = opt + 224

        secs = []
        for i in range(nsec):
            o = sec_off + i * 40
            if o + 40 > len(head):
                raise RuntimeError("段表越界（文件可能被截断）")
            name = head[o:o + 8].rstrip(b"\0").decode(errors="replace")
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", head, o + 8)
            secs.append((name, vaddr, vsize, rawptr, rawsize))

        written = 0
        for p in patches:
            ea = p["ea"]
            data = p["after"]
            rva = ea - image_base
            target = None
            for name, vaddr, vsize, rawptr, rawsize in secs:
                span = max(vsize, rawsize)
                if vaddr <= rva < vaddr + span:
                    delta = rva - vaddr
                    if delta >= rawsize:
                        raise RuntimeError(
                            "地址 0x%x 落在段 %s 的未初始化区（BSS），无文件内容可改"
                            % (ea, name))
                    target = rawptr + delta
                    break
            if target is None:
                raise RuntimeError("地址 0x%x 不属于任何段" % ea)
            f.seek(target)
            f.write(data)
            written += 1

    return "pe-raw-rewrite(%d bytes)" % written


def main():
    ap = argparse.ArgumentParser(description="IDA 无头分析（idalib）")
    ap.add_argument("binary", help="目标二进制路径")
    ap.add_argument("--funcs", action="store_true", help="函数清单")
    ap.add_argument("--decompile", metavar="FUNC", help="反编译指定函数（名称或 0x 地址）")
    ap.add_argument("--strings", type=int, metavar="N", help="字符串 TOP N")
    ap.add_argument("--xrefs", metavar="ADDR", help="地址交叉引用（0x...）")
    ap.add_argument("--imports", action="store_true", help="导入表")
    ap.add_argument("--all", action="store_true", help="概览 + 函数 + 导入 + 字符串50")
    # ---- 修改类动作（会改动数据库；必须配合 --out 导出新文件）----
    ap.add_argument("--patch-bytes", metavar="ADDR:HEX",
                    help="在地址写入十六进制字节，如 0x140001000:9090（NOP NOP）")
    ap.add_argument("--patch-asm", metavar="ADDR:ASM",
                    help="在地址写入汇编，如 0x140001000:jmp 0x140001500")
    ap.add_argument("--out", metavar="PATH",
                    help="修改后导出的新文件路径（必填于 patch 动作；不覆盖原文件）")
    args = ap.parse_args()

    binary = os.path.abspath(args.binary)
    if not os.path.isfile(binary):
        fail("目标文件不存在: " + binary)

    is_patch = bool(args.patch_bytes or args.patch_asm)
    if is_patch and not args.out:
        fail("patch 动作必须提供 --out（导出新文件，不覆盖原文件）",
             hint="例：--patch-bytes 0x140001000:9090 --out ./patched.exe")

    # IDA 官方要求：idapro 必须第一个 import
    try:
        import idapro
    except ImportError as e:
        fail("idalib 不可用（需用 IDA 自带 python 运行）: " + str(e),
             hint="解释器应为 F:/ida93sp2/python311/python.exe")

    opened = False
    try:
        rc = idapro.open_database(binary, True)  # True = 自动分析
        if rc != 0:
            fail("open_database 失败 (rc=%s)" % rc, binary=binary)
        opened = True

        import idautils
        import idc
        import ida_funcs
        import ida_nalt

        res = {"ok": True, "binary": binary}

        want_all = args.all
        want_summary = want_all or not any(
            [args.decompile, args.strings, args.xrefs, args.imports, args.funcs]
        )

        # 函数清单（按需）
        if args.funcs or want_all or want_summary:
            fns = []
            for ea in idautils.Functions():
                fn = ida_funcs.get_func(ea)
                fns.append({
                    "ea": hex(ea),
                    "name": idc.get_func_name(ea),
                    "size": hex(fn.size()) if fn else "0",
                })
            if args.funcs or want_all:
                res["functions"] = fns

        if want_summary:
            segs = [{
                "name": idc.get_segm_name(s),
                "start": hex(s),
                "end": hex(idc.get_segm_end(s)),
            } for s in idautils.Segments()]
            summary = {"segments": segs, "function_count": len(fns)}

            # 导入统计
            try:
                cnt = {"n": 0}

                def _count(ea, name, ord_):
                    cnt["n"] += 1
                    return True

                for i in range(ida_nalt.get_import_module_qty()):
                    ida_nalt.enum_import_names(i, _count)
                summary["import_count"] = cnt["n"]
            except Exception:
                summary["import_count"] = -1

            # 字符串统计
            try:
                sc = idautils.Strings()
                if hasattr(sc, "setup_stritems"):
                    sc.setup_stritems()
                summary["string_count"] = len(list(sc))
            except Exception:
                summary["string_count"] = -1

            res["summary"] = summary

        # 字符串 TOP N
        n_str = args.strings if args.strings else (50 if want_all else 0)
        if n_str:
            sc = idautils.Strings()
            if hasattr(sc, "setup_stritems"):
                sc.setup_stritems()
            res["strings_top"] = [str(s) for s in list(sc)[:n_str]]

        # 导入表
        if args.imports or want_all:
            imp_map = {}

            def _cb(ea, name, ord_):
                imp_map.setdefault(mod_name or "?", []).append(name or ("ord_%s" % ord_))
                return True

            for i in range(ida_nalt.get_import_module_qty()):
                mod_name = ida_nalt.get_import_module_name(i)
                ida_nalt.enum_import_names(i, _cb)
            res["imports"] = imp_map

        # 交叉引用
        if args.xrefs:
            try:
                ea = int(args.xrefs, 0)
            except ValueError:
                fail("--xrefs 需要地址，如 0x140001000")
            refs = []
            for x in idautils.XrefsTo(ea):
                f = ida_funcs.get_func(x.frm)
                refs.append({
                    "frm": hex(x.frm),
                    "type": str(x.type),
                    "func": idc.get_func_name(f.start_ea) if f else None,
                })
            res["xrefs_to"] = refs

        # 反编译
        if args.decompile:
            import ida_hexrays
            target = args.decompile
            ea = None
            if target.lower().startswith("0x"):
                try:
                    ea = int(target, 0)
                except ValueError:
                    fail("无效地址: " + target)
            else:
                for f in idautils.Functions():
                    n = idc.get_func_name(f)
                    if n == target or target in n:
                        ea = f
                        break
            if ea is None:
                sample = [idc.get_func_name(f) for f in list(idautils.Functions())[:15]]
                res["decompile"] = {
                    "error": "函数未找到: %r" % target,
                    "available_sample": sample,
                }
            elif not ida_hexrays.init_hexrays_plugin():
                res["decompile"] = {"error": "Hex-Rays 不可用（许可证或架构不支持）"}
            else:
                try:
                    cf = ida_hexrays.decompile(ea)
                    res["decompile"] = {
                        "ea": hex(ea),
                        "name": idc.get_func_name(ea),
                        "pseudocode": str(cf) if cf else None,
                    }
                except Exception as e:
                    res["decompile"] = {"error": "反编译失败: " + str(e)}

        # ---- patch 动作：改字节 / 改汇编，然后导出到新文件 ----
        if is_patch:
            import ida_bytes
            patches = []
            ok_all = True

            if args.patch_bytes:
                try:
                    addr_s, hex_s = args.patch_bytes.split(":", 1)
                    ea = int(addr_s, 0)
                    data = bytes.fromhex(hex_s.replace(" ", ""))
                except ValueError:
                    fail("--patch-bytes 格式应为 ADDR:HEX，如 0x140001000:9090")
                orig = ida_bytes.get_bytes(ea, len(data))
                if orig is None:
                    fail("地址 0x%x 不可读（是否在未映射段？）" % ea)
                ida_bytes.patch_bytes(ea, data)
                patches.append({
                    "addr": hex(ea), "kind": "bytes",
                    "before": orig.hex(), "after": data.hex(),
                })

            if args.patch_asm:
                try:
                    addr_s, asm = args.patch_asm.split(":", 1)
                    ea = int(addr_s, 0)
                except ValueError:
                    fail("--patch-asm 格式应为 ADDR:ASM，如 0x140001000:jmp 0x140001500")
                try:
                    from keystone import Ks, KS_ARCH_X86, KS_MODE_64  # IDA 自带
                    enc, _ = Ks(KS_ARCH_X86, KS_MODE_64).asm(asm)
                    data = bytes(enc)
                except ImportError:
                    # 退路：用 IDA 自带的汇编器（需 ida_ua/ida_idp 环境）
                    fail("汇编器不可用（keystone 未装），请改用 --patch-bytes",
                         hint="先用 IDA 查好机器码，再用 --patch-bytes 写入")
                before = ida_bytes.get_bytes(ea, len(data))
                ida_bytes.patch_bytes(ea, data)
                patches.append({
                    "addr": hex(ea), "kind": "asm", "asm": asm,
                    "before": before.hex() if before else None, "after": data.hex(),
                })

            if patches:
                # 导出到新文件（不碰原文件）
                out_path = os.path.abspath(args.out)
                os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
                # 传给导出器的是「地址 + 最终字节」，不是展示用的 dict
                raw = [{"ea": int(p["addr"], 16), "after": bytes.fromhex(p["after"])}
                       for p in patches]
                try:
                    method = _export_patched(binary, out_path, raw)
                    res["patch"] = {
                        "ok": True,
                        "patches": patches,
                        "output": out_path,
                        "export_method": method,
                        "note": "原文件未被修改；修改后的二进制已导出到 output",
                    }
                except Exception as e:
                    res["patch"] = {
                        "ok": False,
                        "patches": patches,
                        "error": "导出失败: " + str(e),
                        "hint": "改动只存在于内存数据库，未写盘",
                    }

        emit(res)

    except SystemExit:
        raise
    except Exception as e:
        fail("分析异常: " + str(e), traceback=traceback.format_exc(limit=3))
    finally:
        if opened:
            try:
                idapro.close_database(False)
            except Exception:
                pass


if __name__ == "__main__":
    main()
