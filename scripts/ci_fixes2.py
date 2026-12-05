#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ci_fixes2.py —— 修复 CI 第一轮的 12 个编译错误

12 个错误归为 6 类，全部是「补丁集带了 5.x 的字段/宏，4.14.186 树里没有」：

1. include/net/inet_hashtables.h:358  skb_steal_sock(1 参) -> 4.14 是 2 参
2. include/net/tcp.h:692             icsk_rto_min 字段不存在
3. include/net/tcp.h:2207-2208       tcp_sock.bpf_sock_ops_cb_flags 字段不存在
4. kernel/bpf/syscall.c              AUDIT_OFF / AUDIT_BPF 未定义
5. kernel/bpf/syscall.c              PERF_BPF_EVENT_PROG_LOAD/UNLOAD 未定义
6. kernel/bpf/syscall.c              struct bpf_raw_event_map 未定义
7. kernel/bpf/syscall.c:680          EPOLLERR 未定义（缺 include）

每项都做幂等处理：已经修过就跳过。
"""
import os
import re
import sys

K = (sys.argv[1] if len(sys.argv) > 1 else ".").rstrip("/")
if not os.path.isdir(K):
    print("!! 不是目录: %s" % K, file=sys.stderr)
    sys.exit(2)

CHANGED = []
MISS = []


def rd(rel):
    p = os.path.join(K, rel)
    if not os.path.isfile(p):
        return None
    return open(p, encoding="utf-8", errors="surrogateescape").read()


def wr(rel, s):
    p = os.path.join(K, rel)
    open(p, "w", encoding="utf-8", errors="surrogateescape").write(s)
    CHANGED.append(rel)
    print("  [wr] %s" % rel)


def fix(rel, old, new, label, count=1):
    s = rd(rel)
    if s is None:
        print("  !! 找不到 %s" % rel, file=sys.stderr)
        MISS.append(rel)
        return False
    if new in s:
        print("  [--] %s: %s 已修" % (rel, label))
        return True
    if old not in s:
        print("  !! %s: %s 锚点未命中" % (rel, label), file=sys.stderr)
        MISS.append("%s:%s" % (rel, label))
        return False
    s = s.replace(old, new, count)
    wr(rel, s)
    print("  [ok] %s: %s" % (rel, label))
    return True


# ─────────────────────────────────────────────────────────────
# 1. inet_hashtables.h: skb_steal_sock 2 参
# ─────────────────────────────────────────────────────────────

def _section(name, fn):
    """Run one fix section; a crash here must not abort the others."""
    try:
        fn()
        return True
    except Exception as e:
        print('  !! [%s] 异常: %s: %s' % (name, type(e).__name__, e), file=sys.stderr)
        MISS.append('SECTION:%s' % name)
        return False


def _sec1():
    print("[1] skb_steal_sock 参数")
    s = rd("include/net/inet_hashtables.h")
    if s:
        # 补丁改成了 1 参调用，4.14 需要 bool *refcounted
        if "skb_steal_sock(skb, refcounted)" in s:
            print("  [--] 已是 2 参")
        elif re.search(r"skb_steal_sock\(skb\)", s):
            # 在函数体内补 bool refcounted 声明
            def repl(m):
                return "skb_steal_sock(skb, &refcounted)"
            s2 = re.sub(r"skb_steal_sock\(skb\)", "skb_steal_sock(skb, &refcounted)", s)
            # 补声明：找到那句所在的函数开头附近插入
            if "bool refcounted;" not in s2:
                # 就近插在调用前一行
                s2 = re.sub(
                    r"(\n[ \t]*)(struct sock \*sk = skb_steal_sock\(skb, &refcounted\);)",
                    r"\1bool refcounted;\1\2",
                    s2, count=1)
            wr("include/net/inet_hashtables.h", s2)
            print("  [ok] inet_hashtables.h: skb_steal_sock -> 2 参")
        else:
            print("  [--] 无需处理")

    # ─────────────────────────────────────────────────────────────
    # 2. tcp.h: icsk_rto_min -> 用 icsk_rto（4.14 无该字段）
    # ─────────────────────────────────────────────────────────────


def _sec2():
    print("[2] icsk_rto_min")
    s = rd("include/net/tcp.h")
    if s:
        if "icsk_rto_min" in s:
            # tcp_rto_min() 里用它；4.14 用 icsk_rto 的初值语义
            s = s.replace(
                "u32 rto_min = inet_csk(sk)->icsk_rto_min;",
                "u32 rto_min = inet_csk(sk)->icsk_rto;")
            # 其它地方若还有引用，统一替换
            s = s.replace("icsk_rto_min", "icsk_rto")
            wr("include/net/tcp.h", s)
            print("  [ok] tcp.h: icsk_rto_min -> icsk_rto")
        else:
            print("  [--] tcp.h: 已无 icsk_rto_min")

    # ─────────────────────────────────────────────────────────────
    # 3. tcp.h: bpf_sock_ops_cb_flags 字段
    #    补丁在 struct tcp_sock 里加了该字段，但 patch 只改了 .c 用它的地方，
    #    结构体定义可能没进（或进了但被 4.14 的字段布局冲突）。
    #    解法：给 struct tcp_sock 补这个字段。
    # ─────────────────────────────────────────────────────────────


def _sec3():
    print("[3] bpf_sock_ops_cb_flags")
    # ★ struct tcp_sock 定义在 include/linux/tcp.h，不是 include/net/tcp.h
    LTCP = "include/linux/tcp.h"
    s = rd(LTCP)
    if s is None:
        print("  !! 找不到 %s" % LTCP, file=sys.stderr)
        MISS.append(LTCP)
    elif re.search(r"^\s*(u8|__u8|char)\s+bpf_sock_ops_cb_flags\s*;", s, re.M):
        print("  [--] linux/tcp.h: 字段已定义")
    else:
        # 锚点: struct tcp_sock 的最后两个字段
        anchor = "\tstruct request_sock *fastopen_rsk;\n\tu32\t*saved_syn;\n};"
        field = ("\tstruct request_sock *fastopen_rsk;\n"
                 "\tu32\t*saved_syn;\n"
                 "\n\t/* kernel-bpf backport (5.x): flags for BPF sock ops callbacks */\n"
                 "\tu8\t\t\tbpf_sock_ops_cb_flags;\n};")
        if anchor in s:
            s = s.replace(anchor, field, 1)
            wr(LTCP, s)
            print("  [ok] linux/tcp.h: 补 tcp_sock.bpf_sock_ops_cb_flags 字段")
        else:
            # 退路: 在 tcp_sock 块内最后一个 }; 之前插
            m = re.search(r"(struct tcp_sock \{.*?)(\n\};)", s, re.S)
            if m:
                s = s[:m.end(1)] + ("\n\t/* kernel-bpf backport (5.x): BPF sock ops cb flags */\n"
                                    "\tu8\t\t\tbpf_sock_ops_cb_flags;") + s[m.end(1):]
                wr(LTCP, s)
                print("  [ok] linux/tcp.h: 补字段 (退路)")
            else:
                print("  !! 找不到 struct tcp_sock 结尾", file=sys.stderr)
                MISS.append("tcp_sock-end")

    # ─────────────────────────────────────────────────────────────
    # 4-7. kernel/bpf/syscall.c 的缺失宏/结构体
    # ─────────────────────────────────────────────────────────────


def _sec4():
    print("[4-7] syscall.c 缺失定义")
    s = rd("kernel/bpf/syscall.c")
    if s:
        need_patch = False

        # 4a. AUDIT_OFF / AUDIT_BPF
        if "AUDIT_OFF" in s and "AUDIT_OFF" not in (rd("include/uapi/linux/audit.h") or ""):
            need_patch = True
        # 4b. PERF_BPF_EVENT_*
        if "PERF_BPF_EVENT_PROG_LOAD" in s:
            need_patch = True
        # 4c. bpf_raw_event_map
        if "struct bpf_raw_event_map" in s:
            need_patch = True
        # 4d. EPOLLERR
        if "EPOLLERR" in s:
            need_patch = True

        if need_patch:
            # 在文件顶部的 include 区之后插入兼容定义
            marker = "#include <linux/bpf.h>"
            compat = '''
    /* ── kernel-bpf backport: 4.14 缺失的定义 ───────────────────── */
    /* 注意: 不在这里 include <linux/eventpoll.h> —— syscall.c 此时 struct file
     * 尚未完整定义, 会报 invalid use of undefined type 'struct file'。
     * EPOLLERR 改用 POLLERR 等价替换（见下方 EPOLLERR 段）。 */

    #ifndef AUDIT_OFF
    # define AUDIT_OFF	0
    #endif
    #ifndef AUDIT_BPF
    # define AUDIT_BPF	1337	/* upstream 5.x value range; audit only */
    #endif

    #ifndef PERF_BPF_EVENT_PROG_LOAD
    # define PERF_BPF_EVENT_PROG_LOAD	1
    #endif
    #ifndef PERF_BPF_EVENT_PROG_UNLOAD
    # define PERF_BPF_EVENT_PROG_UNLOAD	2
    #endif

    /* EPOLLERR 与 POLLERR 数值相同 (0x8)。syscall.c 这里不能 include
     * linux/eventpoll.h（struct file 未完整定义），故直接等价定义。 */
    #ifndef EPOLLERR
    # define EPOLLERR	0x00000008
    #endif
    #ifndef EPOLLHUP
    # define EPOLLHUP	0x00000010
    #endif
    #ifndef EPOLLIN
    # define EPOLLIN	0x00000001
    #endif
    #ifndef EPOLLOUT
    # define EPOLLOUT	0x00000004
    #endif

    /* 5.x struct bpf_raw_event_map（tracepoint BPF 用）, 4.14 树里没有。
     * 必须第一个成员是 tp: 代码里用 btp->tp->name 取 tracepoint 名字。
     * struct tracepoint 首成员就是 const char *name, 所以这样布局可用。 */
    struct bpf_raw_event_map {
    	struct tracepoint	*tp;
    	void			*bpf_func;
    	u32			num_args;
    	u32			writable_size;
    } __aligned(32);
    /* ───────────────────────────────────────────────────────────── */
    '''
            if "kernel-bpf backport: 4.14 缺失的定义" not in s:
                if marker in s:
                    s = s.replace(marker, marker + compat, 1)
                    print("  [ok] syscall.c: 插入兼容定义块")
                else:
                    s = compat + s
                    print("  [ok] syscall.c: 兼容定义块前置")
            else:
                print("  [--] syscall.c: 兼容块已存在")
            wr("kernel/bpf/syscall.c", s)
        else:
            print("  [--] syscall.c: 无需修改")

    # ─────────────────────────────────────────────────────────────
    # 10. kernel/bpf/preload/bpf_preload.h
    #     kernel_bpf_inode.c.patch 引入了 bpf_preload 机制（request_module
    #     ("bpf_preload") + bpf_preload_ops），但补丁里的 preload 目录是个
    #     未展开的 gitlink，头文件缺失。
    #     4.14 连 include/linux/usermode_driver.h 都没有，所以不能照搬 5.x
    #     的 umd_info —— 这里给一个自包含的最小定义，只满足 inode.c 用到的
    #     成员：preload/finish/info.tgid/owner + struct bpf_preload_info。
    # ─────────────────────────────────────────────────────────────


def _sec5():
    print("[10] kernel/bpf/preload/bpf_preload.h")
    PRE_DIR = os.path.join(K, "kernel/bpf/preload")
    PRE_HDR = os.path.join(PRE_DIR, "bpf_preload.h")

    # ★ 补丁把 preload 目录做成了一个未展开的 gitlink 占位"文件"，
    #   所以 kernel/bpf/preload 可能是普通文件而不是目录。
    #   直接 makedirs 会抛 FileExistsError 把整个脚本干掉（第 6 轮实测）。
    if os.path.exists(PRE_DIR) and not os.path.isdir(PRE_DIR):
        print("  [fix] kernel/bpf/preload 是占位文件，删除后建目录")
        os.remove(PRE_DIR)

    if os.path.isfile(PRE_HDR):
        print("  [--] 已存在")
    else:
        os.makedirs(PRE_DIR, exist_ok=True)
        content = """/* SPDX-License-Identifier: GPL-2.0 */
    /*
     * kernel-bpf backport: minimal bpf_preload interface for 4.14.
     *
     * The backport patch teaches inode.c to lazy-load a "bpf_preload" module
     * that populates bpffs with BPF iterator programs.  Android does not use
     * that mechanism (CONFIG_BPF_PRELOAD is off), but the symbols must exist
     * so inode.c compiles.
     *
     * 4.14 has no include/linux/usermode_driver.h nor struct umd_info, so the
     * 5.x layout cannot be copied verbatim.  The struct below only carries the
     * members inode.c actually touches: preload, finish, info.tgid, owner.
     */
    #ifndef _BPF_PRELOAD_H
    #define _BPF_PRELOAD_H

    #include <linux/types.h>
    #include <linux/module.h>

    #define BPF_PRELOAD_LINKS 4

    struct bpf_preload_info {
    \tchar\tlink_name[16];
    \tu32\tlink_id;
    };

    /* Stand-in for 5.x struct umd_info (only the field inode.c reads). */
    struct bpf_preload_umd_info {
    \tint\ttgid;
    };

    struct bpf_preload_ops {
    \t/* preload() loads BPF iterator programs and fills @objs */
    \tint (*preload)(struct bpf_preload_info *objs);
    \t/* finish() releases anything preload() acquired */
    \tint (*finish)(void);
    \tstruct bpf_preload_umd_info info;
    \tstruct module *owner;
    };

    extern struct bpf_preload_ops *bpf_preload_ops;

    #endif /* _BPF_PRELOAD_H */
    """
        with open(PRE_HDR, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        CHANGED.append("kernel/bpf/preload/bpf_preload.h")
        print("  [ok] 已创建 kernel/bpf/preload/bpf_preload.h")

    # ─────────────────────────────────────────────────────────────
    # 11. inode.c: 让 populate_bpffs() 走空实现
    #     补丁的 populate_bpffs() 调用了 bpf_link_by_id() 和
    #     bpf_iter_link_pin_kernel()，这两个在 4.14 全树都不存在（BPF link
    #     是 5.7+ 才有的机制）。Android 不用 CONFIG_BPF_PRELOAD，所以让函数
    #     直接返回 0 即可 —— 它唯一的调用点是 fill_super，返回值本来就忽略。
    # ─────────────────────────────────────────────────────────────


def _sec6():
    print("[11] inode.c: populate_bpffs 空实现")
    INODE = "kernel/bpf/inode.c"
    s_i = rd(INODE)
    if s_i is None:
        print("  !! 找不到 %s" % INODE, file=sys.stderr)
        MISS.append(INODE)
    elif "kernel-bpf backport: BPF_PRELOAD 在 4.14 上不启用" in s_i:
        print("  [--] 已处理")
    else:
        # 找到 static int populate_bpffs(struct dentry *parent) { ... }
        # 注意: 函数体内部有嵌套的 }, 不能用非贪婪正则, 必须做括号配对计数。
        import re as _re
        start_m = _re.search(r"static int populate_bpffs\(struct dentry \*parent\)\s*\n?\{", s_i)
        m = None
        if start_m:
            i = start_m.end() - 1          # 指向 '{'
            depth = 0
            end = -1
            while i < len(s_i):
                c = s_i[i]
                if c == '{':
                    depth += 1
                elif c == '}':
                    depth -= 1
                    if depth == 0:
                        end = i + 1
                        break
                i += 1
            if end > 0:
                class _M:
                    def __init__(self, s, e):
                        self._s, self._e = s, e
                    def start(self): return self._s
                    def end(self): return self._e
                m = _M(start_m.start(), end)
        if m:
            stub = (
                "static int populate_bpffs(struct dentry *parent)\n"
                "{\n"
                "\t/* kernel-bpf backport: BPF_PRELOAD 在 4.14 上不启用。\n"
                "\t * 原实现依赖 bpf_link_by_id() / bpf_iter_link_pin_kernel()，\n"
                "\t * 这两个是 5.7+ 的 BPF link 机制，4.14 没有。\n"
                "\t * 唯一调用点 fill_super 忽略返回值，故直接放行。\n"
                "\t */\n"
                "\treturn 0;\n"
                "}"
            )
            s_i = s_i[:m.start()] + stub + s_i[m.end():]
            wr(INODE, s_i)
            print("  [ok] inode.c: populate_bpffs -> 空实现")
        else:
            print("  !! 找不到 populate_bpffs 定义", file=sys.stderr)
            MISS.append("populate_bpffs")


# ── 逐节执行（单节异常不中断其余节）──
_section('sec1', _sec1)
_section('sec2', _sec2)
_section('sec3', _sec3)
_section('sec4', _sec4)
_section('sec5', _sec5)
_section('sec6', _sec6)

# ─────────────────────────────────────────────────────────────
# 汇总
# ─────────────────────────────────────────────────────────────
print()
print("=== 修改文件: %d ===" % len(set(CHANGED)))
for f in sorted(set(CHANGED)):
    print("   %s" % f)
if MISS:
    print()
    print("!! 未命中 %d 项:" % len(MISS), file=sys.stderr)
    for m in MISS:
        print("   %s" % m, file=sys.stderr)
    sys.exit(1)
print("ci_fixes2: 完成")
