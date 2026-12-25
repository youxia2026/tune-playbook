# -*- coding: utf-8 -*-
"""TUNE 发布前置/恢复工具 v1.0（发布红线 · 法则 9 配套工具）

原因：deploy 会把整个目录原样打包上传，tools/、data/ 等工作文件
（内部脚本、原始底稿、成交价基线）混入即等于内部数据公开。
铁律：发布目录只留入口文件，工作文件放 _hold。

用法（发布前）：
    python publish_hold.py prep <发布目录> <暂存目录> <要移出的目录或文件名...>

用法（发布后）：
    python publish_hold.py restore <发布目录> <暂存目录>

配套：发布后先 restore 搬回，再跑 tune_sanitize_scan.py 复扫。
"""
import io
import os
import shutil
import sys

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")


def prep(app_dir, hold_dir, names):
    if not os.path.isdir(app_dir):
        print("❌ 发布目录不存在: %s" % app_dir)
        sys.exit(2)
    os.makedirs(hold_dir, exist_ok=True)
    for n in names:
        src = os.path.join(app_dir, n)
        if not os.path.exists(src):
            continue
        dst = os.path.join(hold_dir, n)
        if os.path.isdir(dst):
            shutil.rmtree(dst)
        elif os.path.isfile(dst):
            os.remove(dst)
        shutil.move(src, dst)
        print("移出", n)
    print("--- 发布目录现状 ---")
    for n in sorted(os.listdir(app_dir)):
        p = os.path.join(app_dir, n)
        size = os.path.getsize(p) if os.path.isfile(p) else "<dir>"
        print(" ", n, size)


def restore(app_dir, hold_dir):
    if not os.path.isdir(hold_dir):
        print("❌ 暂存目录不存在: %s" % hold_dir)
        sys.exit(2)
    for n in sorted(os.listdir(hold_dir)):
        src = os.path.join(hold_dir, n)
        dst = os.path.join(app_dir, n)
        if os.path.exists(dst):
            print("[跳过] 目标已存在: %s" % n)
            continue
        shutil.move(src, dst)
        print("搬回", n)


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    cmd = sys.argv[1]
    app_dir = os.path.abspath(sys.argv[2])
    hold_dir = os.path.abspath(sys.argv[3]) if len(sys.argv) > 3 else None
    if cmd == "prep":
        if len(sys.argv) < 5:
            print("prep 需要：发布目录 暂存目录 要移出的名称列表")
            sys.exit(2)
        prep(app_dir, hold_dir, sys.argv[4:])
    elif cmd == "restore":
        if hold_dir is None:
            print("restore 需要：发布目录 暂存目录")
            sys.exit(2)
        restore(app_dir, hold_dir)
    else:
        print("未知命令: %s（支持 prep / restore）" % cmd)
        sys.exit(2)


if __name__ == "__main__":
    main()
