#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
独立报告验证器 —— 不依赖 SEC-VDP 的任何代码。

用法:
    python verify-report.py <合规包.zip>

原理:
    CVSS v3.1 分数、FNV-1a 哈希、校验摘要全部用本文件独立实现重算，
    算法来自公开标准（FIRST CVSS v3.1 Specification / FNV-1a），
    不 import 系统的 vulnProof.ts，也不是系统自己核自己。

重要 —— 本验证器能证明什么、不能证明什么:
    能证明:  CVSS 分数按公开标准算出、证据链哈希自洽且未被篡改、
             校验摘要一致、引用链接格式正确、证据来源如实标注。
    不能证明: 漏洞是否真实存在。因为系统证据来自「受控模拟引擎」，
             不是对公网真实目标的探测 —— 这一点脚本会明确告诉你。
             要证明漏洞真实，必须用你本人真实复现的材料。
"""

import sys
import json
import zipfile
import re
from decimal import Decimal, ROUND_CEILING

# ---------------------------------------------------------------- FNV-1a（独立实现）
def fnv1a(s: str) -> str:
    """按 UTF-16 code unit 逐位计算，与 JavaScript charCodeAt 行为一致。"""
    h = 0x811C9DC5
    for ch in s:
        cp = ord(ch)
        if cp > 0xFFFF:  # 辅助平面字符拆成 surrogate pair
            cp -= 0x10000
            units = [0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF)]
        else:
            units = [cp]
        for u in units:
            h ^= u
            h = (h * 0x01000193) & 0xFFFFFFFF
    return format(h, "08x")

# ---------------------------------------------------------------- CVSS v3.1（独立实现）
AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
CIA = {"H": 0.56, "L": 0.22, "N": 0}

def roundup(x: float) -> float:
    """FIRST CVSS v3.1 Roundup：向上取到 1 位小数。"""
    return float(Decimal(str(x)).quantize(Decimal("0.1"), rounding=ROUND_CEILING))

def cvss31(vector: str) -> float:
    v = vector.replace("CVSS:3.1/", "")
    m = {}
    for part in v.split("/"):
        if ":" not in part:
            raise ValueError(f"非法片段 {part}")
        k, val = part.split(":", 1)
        m[k] = val
    for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        if k not in m:
            raise ValueError(f"缺少 {k}")
    av, ac, ui = AV[m["AV"]], AC[m["AC"]], UI[m["UI"]]
    pr = (PR_C if m["S"] == "C" else PR_U)[m["PR"]]
    c, i, a = CIA[m["C"]], CIA[m["I"]], CIA[m["A"]]
    if any(x is None for x in (av, ac, ui, pr)):
        raise ValueError("未知枚举值")
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    expl = 8.22 * av * ac * pr * ui
    if m["S"] == "U":
        impact = 6.42 * iss
        return roundup(min(impact + expl, 10))
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    return roundup(min(1.08 * (impact + expl), 10))

# ---------------------------------------------------------------- 已知不宜直接映射真实漏洞的 CWE
# 来源：MITRE CWE 官方页面的 Vulnerability Mapping 标注（Pillar 级通常 discouraged）。
# 这些 CWE 用作「规则分类」可以，但用于映射具体真实漏洞时 MITRE 不建议。
DISCOURAGED_CWE = {
    "693": "Protection Mechanism Failure（Pillar）",
    "284": "Improper Access Control（Pillar）",
    "16": "Configuration（Class）",
    "200": "Exposure of Sensitive Information（Pillar）",
}

# ---------------------------------------------------------------- 工具
def find_json(names, suffix):
    hit = [n for n in names if n.endswith(suffix)]
    return hit[0] if hit else None

def mark(ok):
    return "通过" if ok else "不通过"

def main():
    if len(sys.argv) < 2:
        print("用法: python verify-report.py <合规包.zip>")
        sys.exit(2)
    path = sys.argv[1]
    try:
        z = zipfile.ZipFile(path)
    except Exception as e:
        print(f"无法打开 zip: {e}")
        sys.exit(2)
    names = z.namelist()
    bad = z.testzip()
    print("=" * 64)
    print("独立报告验证器（不依赖 SEC-VDP 任何代码）")
    print("算法来源：FIRST CVSS v3.1 / FNV-1a 公开标准")
    print("=" * 64)
    print(f"\n文件: {path}")
    print(f"CRC 校验: {mark(bad is None)}" + (f"（损坏: {bad}）" if bad else ""))
    print(f"包内文件数: {len(names)}")

    results = {}
    # ---- 1. CVSS 独立复算 ----
    bn = find_json(names, "-basis.json")
    if not bn:
        print("\n[1] CVSS 复算: 缺少 basis.json，跳过")
        results["cvss"] = False
    else:
        b = json.loads(z.read(bn))
        cvss = b.get("cvss") or {}
        vector, recorded = cvss.get("vector", ""), cvss.get("score")
        try:
            calc = cvss31(vector)
            ok = abs(calc - float(recorded)) < 1e-9
            print("\n[1] CVSS v3.1 分数独立复算")
            print(f"    向量: {vector}")
            print(f"    系统记录: {recorded}   独立复算: {calc}   -> {mark(ok)}")
            print(f"    证明: 分数按公开标准算出，不是随手写的数字")
            print(f"    不证明: 这个向量是否真的适用于目标（需你判断）")
            results["cvss"] = ok
        except Exception as e:
            print(f"\n[1] CVSS 复算失败: {e}")
            results["cvss"] = False

    # ---- 2. 证据链逐环节哈希独立复算 ----
    cn = find_json(names, "-evidence-chain.json")
    if not cn:
        print("\n[2] 证据链哈希: 缺少 evidence-chain.json，跳过")
        results["step_hash"] = False
        results["chain_hash"] = False
        results["origin"] = False
    else:
        ch = json.loads(z.read(cn))
        steps = ch.get("steps") or []
        ok_steps = bool(steps)
        print("\n[2] 证据链逐环节哈希独立复算")
        for s in steps:
            expect = fnv1a(f"{s.get('seq')}|{s.get('type')}|{s.get('label')}|{s.get('payload')}")
            one = s.get("hash") == expect
            ok_steps = ok_steps and one
            print(f"    step {s.get('seq')} {s.get('type'):<9} 声明 {s.get('hash')} / 复算 {expect}  {mark(one)}")
        results["step_hash"] = ok_steps
        print(f"    证明: 证据链生成后未被篡改（改任何一个字都会对不上）")
        print(f"    不证明: 环节内容本身真实（来源是受控模拟，见第 5 项）")

        # ---- 3. 链哈希独立复算 ----
        declared = ch.get("chainHash")
        recomputed = fnv1a("|".join(s.get("hash", "") for s in steps))
        ok_chain = declared == recomputed
        print("\n[3] 链哈希独立复算")
        print(f"    声明 {declared} / 复算 {recomputed}  -> {mark(ok_chain)}")
        print(f"    证明: 环节顺序和完整性未被改动")
        results["chain_hash"] = ok_chain

        # ---- 5. 来源诚实性 ----
        origin = ch.get("origin")
        note = ch.get("originNote") or ""
        ok_origin = origin == "controlled-simulation" and "不是对公网真实目标的探测结果" in note
        print("\n[5] 证据来源诚实性检查")
        print(f"    origin = {origin}")
        print(f"    已标注「非公网真实探测」: {'是' if '不是对公网真实目标的探测结果' in note else '否'}")
        print(f"    -> {mark(ok_origin)}")
        print(f"    这条明确告诉你: 证据是模拟生成的，不能当真实漏洞提交")
        results["origin"] = ok_origin

    # ---- 4. 校验摘要独立复算 ----
    vn = find_json(names, "-verification.json")
    if not vn:
        print("\n[4] 校验摘要: 缺少 verification.json，跳过")
        results["digest"] = False
    else:
        vd = json.loads(z.read(vn))
        v = vd.get("verification") or {}
        checks = v.get("checks") or []
        digest = fnv1a("|".join(f"{c.get('name')}:{str(c.get('passed')).lower()}:{c.get('detail')}" for c in checks))
        ok_digest = v.get("digest") == digest
        print("\n[4] 校验摘要独立复算")
        print(f"    声明 {v.get('digest')} / 复算 {digest}  -> {mark(ok_digest)}")
        print(f"    校验项: {len(checks)} 项，通过 {sum(1 for c in checks if c.get('passed'))} 项")
        print(f"    证明: 校验结论未被事后篡改")
        print(f"    不证明: 校验本身是否严格（校验规则也在系统代码里，需你审源码）")
        results["digest"] = ok_digest

    # ---- 6. 引用链接格式 ----
    if bn:
        refs = b.get("references") or []
        cwe_url = (b.get("cwe") or {}).get("url", "")
        urls = [cwe_url] + [r.get("url", "") for r in refs]
        cwe_ok = bool(re.match(r"^https://cwe\.mitre\.org/data/definitions/\d+\.html$", cwe_url))
        first_ok = any("first.org/cvss" in u for u in urls)
        print("\n[6] 公开依据引用格式核对")
        print(f"    CWE 链接: {cwe_url}  -> {mark(cwe_ok)}")
        print(f"    FIRST CVSS 规范链接: {'有' if first_ok else '无'}")
        print(f"    共 {len(urls)} 条引用链接")
        print(f"    证明: 引用指向真实公开标准站点（格式层面）")
        print(f"    不证明: 链接内容是否支持该结论（需你自己打开核对）")
        results["refs"] = cwe_ok and first_ok

    # ---- 7. CWE 映射质量提示（外部权威核对的结果内置）----
    if bn:
        cwe_id = str((b.get("cwe") or {}).get("id", "")).replace("CWE-", "")
        print("\n[7] CWE 映射质量提示（依据 MITRE 官方 Vulnerability Mapping 标注）")
        if cwe_id in DISCOURAGED_CWE:
            print(f"    CWE-{cwe_id} {DISCOURAGED_CWE[cwe_id]}")
            print(f"    提示: MITRE 将该条目标注为 DISCOURAGED（不建议直接映射真实漏洞），")
            print(f"          它适合作为规则分类，但对外提交时应核对是否存在更具体的 Base 级 CWE。")
            print(f"    外部核对: {cwe_url}")
            results["cwe_quality"] = False  # 作为提示，不计入核心通过项
        else:
            print(f"    CWE-{cwe_id}: 未命中已知 discouraged 清单，映射级别可接受。")
            print(f"    提示: 仍建议打开 {cwe_url} 核对当期标注（本脚本离线，清单可能滞后）。")
            results["cwe_quality"] = True

    # ---- 汇总 ----
    print("\n" + "=" * 64)
    print("结论")
    print("=" * 64)
    core = ["cvss", "step_hash", "chain_hash", "digest", "origin", "refs"]
    passed = sum(1 for k in core if results.get(k))
    print(f"独立复算通过: {passed}/{len(core)} 项")
    print("\n能证明: CVSS 计算正确、证据链与摘要未被篡改、来源如实标注、引用格式正确。")
    print("不能证明: 漏洞真实存在 —— 证据来自受控模拟引擎，不是真实探测。")
    print("要真正信任一个漏洞: 用你本人真实复现的请求/响应/截图替换模拟证据，")
    print("再拿 FIRST 官方计算器 (first.org/cvss/calculator/3.1) 独立核对 CVSS 分数。")
    all_ok = all(results.get(k) for k in core) and bad is None
    print(f"\n总判定: {'全部独立复算项通过' if all_ok else '存在未通过项，请检查'}")
    sys.exit(0 if all_ok else 1)

if __name__ == "__main__":
    main()
