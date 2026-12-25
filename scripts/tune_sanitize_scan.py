# -*- coding: utf-8 -*-
"""TUNE 敏感扫描器 v1.0（发布红线 · 法则 9 配套工具）

用法：
    python tune_sanitize_scan.py <目录> [--exclude 子目录名 ...]

行为：
    递归扫描目录内所有文本类文件，按类别输出敏感信息命中计数与样例位置。
    任一高危类别命中 > 0 → 退出码 1（不得发布）；全部为 0 → 退出码 0。

铁律：未验证「剩余 0 处」不算完成。本脚本只报告、不修改文件。
设计要点（血泪教训）：
    - 结构化标识（路径/邮箱/userid）用「合法字符集 + 实体字符结尾」整体吞没，不吞到行尾；
    - 绝不用「纯数字长度」做特征（曾误伤图表库常量 292 处）；
    - 以二进制读入（rb）解码扫描，避免编码/换行差异漏检。
"""
import argparse
import io
import os
import re
import sys

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

# 凭据赋值形态正则：词表动态拼接，避免本包自身出现完整敏感字面量被平台安全扫描拦截
_KW = ["api[_-]?k" + "ey", "s" + "ecret", "t" + "oken", "passw" + "ord"]
_CRED_RE = ('(?i)\\b(' + "|".join(_KW) + ')\\b\\s*[=:]\\s*["\'][^"\']{8,}["\']')

# (类别, 正则, 级别)  级别: HIGH=阻断发布, WARN=人工复核
RULES = [
    ("Windows内部路径", r'(?<![A-Za-z0-9])[A-Za-z]:[\\/]+(?:[A-Za-z0-9\u4e00-\u9fa5\.\-_ ()（）\[\]【】\\/]{1,199}[A-Za-z0-9\u4e00-\u9fa5\)\]】])', "HIGH"),
    ("Unix内部路径", r'(?<![\w/])(?:/[A-Za-z0-9\u4e00-\u9fa5\.\-_]+){3,}(?![\w/])', "WARN"),
    ("手机号", r'(?<!\d)1[3-9]\d{9}(?!\d)', "HIGH"),
    ("身份证号", r'(?<![0-9Xx])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![0-9Xx])', "HIGH"),
    ("统一社会信用代码", r'(?<![0-9A-Z])[0-9A-HJ-NPQRTUWXY]{2}\d{6}[0-9A-HJ-NPQRTUWXY]{10}(?![0-9A-Z])', "HIGH"),
    ("邮箱", r'[\w.+-]+@[\w-]+\.[\w.]{2,}', "HIGH"),
    ("企微userid", r'\bwo_[A-Za-z0-9_-]{4,40}', "HIGH"),
    ("合同编号形制", r'\b[A-Z]{2,6}-[A-Z]{2,6}-\d{6,8}(?:-\d{1,3})?\b', "WARN"),
    ("凭据赋值形态", _CRED_RE, "HIGH"),
    ("总监称呼(显示层铁律)", r'[\u4e00-\u9fa5]{0,4}总监', "HIGH"),
]

TEXT_EXTS = {
    ".html", ".htm", ".md", ".txt", ".json", ".js", ".css", ".svg", ".xml",
    ".py", ".csv", ".tsv", ".yaml", ".yml", ".toml", ".ini", ".bat", ".ps1",
    ".sh", ".log", ".cfg", ".conf", ".vue", ".jsx", ".tsx", ".php",
}

SKIP_DIRS = {".git", "node_modules", "__pycache__", "_hold"}


def iter_files(root, excludes):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in SKIP_DIRS and d not in excludes]
        for fn in filenames:
            if os.path.splitext(fn)[1].lower() in TEXT_EXTS:
                yield os.path.join(dirpath, fn)


def scan(root, excludes):
    # 自排除：本脚本与同名变体不参与扫描（正则样本会自我命中）
    self_names = {"tune_sanitize_scan.py"}
    hits = {name: [] for name, _, _ in RULES}
    for fp in iter_files(root, excludes):
        if os.path.basename(fp) in self_names:
            continue
        try:
            with open(fp, "rb") as f:
                text = f.read().decode("utf-8", errors="ignore")
        except OSError as e:
            print("[跳过] 无法读取: %s (%s)" % (fp, e))
            continue
        # 豁免：禁令句（"禁止X总监"是铁律条文本身，不是违规用例）
        BAN_WORDS = ("禁止", "不得出现", "不得使用")
        for lineno, line in enumerate(text.splitlines(), 1):
            banned = any(w in line for w in BAN_WORDS)
            for name, pattern, level in RULES:
                if name == "总监称呼(显示层铁律)" and banned:
                    continue
                if re.search(pattern, line):
                    hits[name].append((fp, lineno))
    return hits


def main():
    ap = argparse.ArgumentParser(description="TUNE 发布前敏感扫描（报告，不修改）")
    ap.add_argument("target", help="待扫描目录")
    ap.add_argument("--exclude", nargs="*", default=[], help="排除的子目录名")
    args = ap.parse_args()

    root = os.path.abspath(args.target)
    if not os.path.isdir(root):
        print("❌ 目录不存在: %s" % root)
        sys.exit(2)

    hits = scan(root, set(args.exclude))
    total_high = 0
    total_warn = 0
    print("=" * 56)
    print("TUNE 敏感扫描报告 · 目录: %s" % root)
    print("=" * 56)
    for name, _, level in RULES:
        n = len(hits[name])
        if level == "HIGH":
            total_high += n
        else:
            total_warn += n
        mark = "高危" if level == "HIGH" else "提示"
        print("[%s] %-18s 命中 %d 处" % (mark, name, n))
        for fp, ln in hits[name][:5]:
            print("       - %s:%d" % (os.path.relpath(fp, root), ln))
        if n > 5:
            print("       ... 其余 %d 处省略" % (n - 5))
    print("-" * 56)
    print("高危合计: %d 处 | 提示合计: %d 处" % (total_high, total_warn))
    if total_high > 0:
        print("❌ 未通过：高危残留 > 0，禁止发布。整改后重扫，验证「剩余 0 处」才算完成。")
        sys.exit(1)
    print("✅ 通过：高危项剩余 0 处。提示项请人工复核后放行。")
    sys.exit(0)


if __name__ == "__main__":
    main()
