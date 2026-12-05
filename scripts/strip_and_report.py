import re
import sys
from collections import defaultdict

ANSI = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")
# GitHub Actions 日志每行前缀: 2026-12-05T01:08:16.6552050Z
TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z\s?")
# /path/to/foo.c:123:45: error: message
ERR = re.compile(
    r"^(?P<file>/[^:\s]+):(?P<line>\d+):(?P<col>\d+):\s*"
    r"(?P<sev>error|fatal error):\s*(?P<msg>.*)$")


def short_path(f):
    """把 CI 的绝对路径缩成内核树内相对路径。"""
    for marker in ("/kernel/kernel/", "/kernel/net/", "/kernel/include/",
                   "/kernel/fs/", "/kernel/mm/", "/kernel/security/",
                   "/kernel/drivers/", "/kernel/arch/", "/kernel/sound/",
                   "/kernel/block/", "/kernel/ipc/", "/kernel/lib/"):
        if marker in f:
            return marker.split("/kernel/")[1] + f.split(marker, 1)[1]
    if "/kernel/" in f:
        return f.split("/kernel/", 1)[1]
    return f


def main():
    if len(sys.argv) < 2:
        print("用法: strip_and_report.py <log>", file=sys.stderr)
        return 2
    path = sys.argv[1]
    try:
        raw = open(path, encoding="utf-8", errors="replace").read()
    except OSError as e:
        print("读不到日志: %s" % e, file=sys.stderr)
        return 2

    text = ANSI.sub("", raw)

    per_file = defaultdict(list)
    seen = set()

    for line in text.split("\n"):
        line = TS.sub("", line)
        m = ERR.match(line.strip())
        if not m:
            continue
        f = m.group("file")
        msg = m.group("msg").strip()
        key = (f, m.group("line"), msg)
        if key in seen:
            continue
        seen.add(key)
        per_file[f].append((int(m.group("line")), msg, m.group("sev")))

    total = sum(len(v) for v in per_file.values())

    print()
    print("=" * 78)
    print("  编译错误汇总 (make -k): 共 %d 条, 涉及 %d 个文件" % (total, len(per_file)))
    print("=" * 78)

    if total == 0:
        print("  未提取到 error: 行 —— 可能是链接期错误。日志末尾:")
        tail = [l for l in text.split("\n") if l.strip()][-40:]
        for line in tail:
            print("  " + line)
        return 0

    print()
    print("-- 按文件统计（错误多的在前）--")
    for f in sorted(per_file, key=lambda x: -len(per_file[x])):
        print("  %3d  %s" % (len(per_file[f]), short_path(f)))

    print()
    print("-- 详细错误 --")
    for f in sorted(per_file, key=lambda x: -len(per_file[x])):
        print()
        print("### %s  (%d 条)" % (short_path(f), len(per_file[f])))
        for line_no, msg, sev in sorted(per_file[f]):
            print("  %5d  [%s] %s" % (line_no, sev, msg))

    print()
    print("=" * 78)
    return 0


if __name__ == "__main__":
    sys.exit(main())
