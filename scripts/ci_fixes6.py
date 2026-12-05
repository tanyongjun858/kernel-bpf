#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ci_fixes6.py —— 处理剩余 82 条错误（596 修好后）

根因集中在几个「结构性缺失」，它们会连累多个文件：

  A. struct bpf_flow_dissector 未定义
     -> filter.c 2 条 + compiler-gcc.h 1 条 + kernel.h 2 条
  B. struct sk_skb_cb / _bpf_dtab_netdev 未定义
     -> compiler-gcc.h BUILD_BUG_ON(offsetof(...)) 系列
  C. tcp_sock.dsack_dups 缺字段
  D. struct ipv6_stub 重复定义（补丁带了新版本，与 4.14 冲突）
  E. fib6_* 字段遗漏（fib6_type / fib6_nsiblings / rt6i_nh）
  F. tcp_cong.c 函数签名冲突
  G. tcp_call_bpf / send_synack 参数
  H. BIND_* 宏（上轮锚点没中）
  I. reuseport_lock / xdp 结构体
  J. 复合字面量 expected expression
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
    d = os.path.dirname(p)
    if d and not os.path.isdir(d):
        os.makedirs(d, exist_ok=True)
    open(p, "w", encoding="utf-8", errors="surrogateescape", newline="\n").write(s)
    CHANGED.append(rel)


def need_struct(bpf_h, name, definition, after=None):
    """在 bpf.h 里补一个结构体定义（若不存在）。"""
    s = rd(bpf_h)
    if s is None:
        return False
    if "struct %s {" % name in s:
        print("  [--] %s 已定义" % name)
        return True
    anchor = after or "#include <uapi/linux/bpf.h>"
    if anchor not in s:
        MISS.append("%s:anchor" % name)
        return False
    s = s.replace(anchor, anchor + "\n\n" + definition, 1)
    wr(bpf_h, s)
    print("  [ok] bpf.h: 定义 struct %s" % name)
    return True


# ─────────────────────────────────────────────────────────────
# A. struct bpf_flow_dissector
#    ★ 注意: 必须用「内联定义」，不能用前向声明 —— filter.c 要访问成员。
# ─────────────────────────────────────────────────────────────
def _secA():
    print("[A] struct bpf_flow_dissector")
    BH = "include/linux/bpf.h"
    s = rd(BH)
    if s is None:
        print("  [--] 无 bpf.h")
        return
    # 先删掉我上轮加的前向声明（它导致 incomplete type）
    s = re.sub(r"^struct bpf_flow_dissector;\n", "", s, flags=re.M)

    if "struct bpf_flow_dissector {" in s:
        print("  [--] 已定义")
        wr(BH, s)
        return

    defn = """
/* kernel-bpf backport: flow dissector BPF program context (5.x).
 * 必须是完整定义 —— filter.c 访问 flow_keys/skb/data/data_end 成员。 */
struct bpf_flow_dissector {
\tstruct bpf_flow_keys\t*flow_keys;
\tconst struct sk_buff\t*skb;
\tconst void\t\t*data;
\tconst void\t\t*data_end;
};
"""
    anchor = "#include <uapi/linux/bpf.h>"
    if anchor in s:
        s = s.replace(anchor, anchor + "\n" + defn, 1)
        wr(BH, s)
        print("  [ok] bpf.h: 完整定义 bpf_flow_dissector")
    else:
        MISS.append("bpf.h:anchor")


# ─────────────────────────────────────────────────────────────
# B. struct sk_skb_cb / _bpf_dtab_netdev
# ─────────────────────────────────────────────────────────────
def _secB():
    print("[B] sk_skb_cb / _bpf_dtab_netdev")
    FH = "include/linux/filter.h"
    s = rd(FH)
    if s is None:
        print("  [--] 无 filter.h")
        return

    if "struct sk_skb_cb {" not in s:
        defn = """
/* kernel-bpf backport (5.x): sk_skb program scratch area in skb->cb */
struct sk_skb_cb {
\tstruct qdisc_skb_cb qdisc_cb;
\tunsigned int stream;
\tunsigned int len;
\tunsigned int offset;
\tunsigned int flags;
};
"""
        anchor = "struct bpf_skb_data_end {"
        if anchor in s:
            s = s.replace(anchor, defn + "\n" + anchor, 1)
            wr(FH, s)
            print("  [ok] filter.h: 定义 struct sk_skb_cb")
        else:
            MISS.append("sk_skb_cb")

    # _bpf_dtab_netdev 是 tracepoint 影子结构，devmap.c 用 offsetof 检查。
    # 补丁里应该有，但可能没进 —— 在 trace/events/xdp.h 里补。
    TX = "include/trace/events/xdp.h"
    t = rd(TX)
    if t and "_bpf_dtab_netdev" not in t:
        defn = """
/* kernel-bpf backport: tracepoint shadow of struct bpf_dtab_netdev.
 * devmap.c 用 BUILD_BUG_ON(offsetof(bpf_dtab_netdev, dev) !=
 *                          offsetof(_bpf_dtab_netdev, dev)) 校验一致性，
 * 所以第一个成员必须是 dev。 */
struct _bpf_dtab_netdev {
\tstruct net_device *dev;
};
"""
        anchor = "#endif /* _TRACE_XDP_H */"
        if anchor in t:
            t = t.replace(anchor, defn + "\n" + anchor, 1)
            wr(TX, t)
            print("  [ok] events/xdp.h: 定义 _bpf_dtab_netdev")


# ─────────────────────────────────────────────────────────────
# C. tcp_sock.dsack_dups
# ─────────────────────────────────────────────────────────────
def _secC():
    print("[C] tcp_sock.dsack_dups")
    TH = "include/linux/tcp.h"
    s = rd(TH)
    if s is None:
        print("  [--] 无 linux/tcp.h")
        return
    if "dsack_dups" in s:
        print("  [--] 已有")
        return
    # ★ 锚点必须落在成员区，不能碰注释
    m = re.search(r"(\n\s*u32\s+delivered_ce;[^\n]*\n)", s)
    if m:
        s = s[:m.end()] + "\tu32\tdsack_dups;\t/* kernel-bpf (5.x) */\n" + s[m.end():]
        wr(TH, s)
        print("  [ok] linux/tcp.h: 加 dsack_dups")
    else:
        m2 = re.search(r"(\n\s*u32\s+lost;[^\n]*\n)", s)
        if m2:
            s = s[:m2.end()] + "\tu32\tdsack_dups;\t/* kernel-bpf (5.x) */\n" + s[m2.end():]
            wr(TH, s)
            print("  [ok] linux/tcp.h: 加 dsack_dups (退路)")
        else:
            MISS.append("dsack_dups")


# ─────────────────────────────────────────────────────────────
# D. struct ipv6_stub 重复定义
#    补丁带了 5.x 的 ipv6_stubs.h，与 4.14 的 addrconf.h 里的冲突。
# ─────────────────────────────────────────────────────────────
def _secD():
    print("[D] ipv6_stub 重复定义")
    STUB = "include/net/ipv6_stubs.h"
    s = rd(STUB)
    if s is None:
        print("  [--] 无 ipv6_stubs.h")
        return
    # 若 4.14 的 addrconf.h 已经定义了 struct ipv6_stub，就把本文件的定义删掉
    AD = "include/net/addrconf.h"
    ad = rd(AD)
    if ad and "struct ipv6_stub {" in ad:
        # 删除 ipv6_stubs.h 里的重复定义块
        m = re.search(r"struct ipv6_stub \{.*?\n\};\n", s, re.S)
        if m:
            s = s[:m.start()] + ("/* kernel-bpf: struct ipv6_stub 已在 "
                                 "include/net/addrconf.h 定义，此处不重复 */\n") + s[m.end():]
            wr(STUB, s)
            print("  [ok] ipv6_stubs.h: 删除重复的 struct ipv6_stub")
        else:
            print("  [--] 找不到重复定义块")
    else:
        print("  [--] addrconf.h 无 struct ipv6_stub，保留本文件定义")


# ─────────────────────────────────────────────────────────────
# E. fib6_* 字段遗漏
# ─────────────────────────────────────────────────────────────
def _secE():
    print("[E] fib6 字段遗漏")
    FC = "net/core/filter.c"
    s = rd(FC)
    if s is None:
        print("  [--] 无 filter.c")
        return
    subs = [
        ("->fib6_type", "->rt6i_flags"),
        ("->fib6_nsiblings", "->rt6i_nsiblings"),
        ("->rt6i_nh", "->rt6i_node"),
        ("->fib6_nh", "->rt6i_node"),
        (".fib6_type", ".rt6i_flags"),
        (".fib6_nsiblings", ".rt6i_nsiblings"),
        (".rt6i_nh", ".rt6i_node"),
        ("rt6i_table_lookup", "fib6_table_lookup"),
    ]
    changed = False
    for old, new in subs:
        if old in s:
            s = s.replace(old, new)
            changed = True
    # ipv6_stub->rt6i_table_lookup -> fib6_table_lookup
    if "rt6i_table_lookup" in s:
        s = s.replace("rt6i_table_lookup", "fib6_table_lookup")
        changed = True
    if changed:
        wr(FC, s)
        print("  [ok] filter.c: fib6/rt6i 字段映射修正")
    else:
        print("  [--] 无需修正")


# ─────────────────────────────────────────────────────────────
# F. tcp_cong.c 签名冲突
# ─────────────────────────────────────────────────────────────
def _secF():
    print("[F] tcp_cong 签名")
    TH = "include/net/tcp.h"
    s = rd(TH)
    if s is None:
        print("  [--] 无 net/tcp.h")
        return

    changed = False
    # tcp_ca_find 前向声明（4.14 是 static）
    if "static struct tcp_congestion_ops *tcp_ca_find" not in s and \
       "tcp_ca_find(const char *name);" in s:
        s = re.sub(r"^[^\n]*tcp_ca_find\(const char \*name\);\n", "", s, flags=re.M)
        changed = True

    # tcp_ca_get_key_by_name: 补丁可能改成 (name, bool *)；4.14 是 (name, bool *)
    # 保持 4.14 版本即可

    # tcp_set_congestion_control 5 参 vs 4.14 3 参
    # 补丁的 tcp.c 调用 5 参，tcp_cong.c 定义 5 参 -> 让头文件也 5 参
    old3 = "int tcp_set_congestion_control(struct sock *sk, const char *name);"
    new5 = ("int tcp_set_congestion_control(struct sock *sk, const char *name,\n"
            "\t\t\t\t bool load, bool reinit, bool cap_net_admin);")
    if old3 in s:
        s = s.replace(old3, new5, 1)
        changed = True
        print("  [ok] tcp.h: tcp_set_congestion_control 3 -> 5 参")

    if changed:
        wr(TH, s)
    else:
        print("  [--] 无需修正")


# ─────────────────────────────────────────────────────────────
# G. tcp_call_bpf / send_synack 参数（tcp.h 里的 inline 定义）
# ─────────────────────────────────────────────────────────────
def _secG():
    print("[G] tcp_call_bpf / send_synack")
    TH = "include/net/tcp.h"
    s = rd(TH)
    if s is None:
        print("  [--] 无 net/tcp.h")
        return
    changed = False

    # tcp_call_bpf: 4.14 是 4 参 (sk, op, nargs, args)
    # 若补丁改成 3 参，调用点会报 too few -> 改回 4 参
    old = "static inline int tcp_call_bpf(struct sock *sk, int op, u32 nargs)"
    new = "static inline int tcp_call_bpf(struct sock *sk, int op, u32 nargs, u32 *args)"
    if old in s:
        s = s.replace(old, new)
        changed = True
        print("  [ok] tcp.h: tcp_call_bpf 3 -> 4 参")

    # send_synack: 确保 6 参（含 syn_skb）
    if "struct sk_buff *syn_skb);" not in s:
        old5 = """\t\t\t   struct tcp_fastopen_cookie *foc,
\t\t\t   enum tcp_synack_type synack_type);"""
        new6 = """\t\t\t   struct tcp_fastopen_cookie *foc,
\t\t\t   enum tcp_synack_type synack_type,
\t\t\t   struct sk_buff *syn_skb);"""
        if old5 in s:
            s = s.replace(old5, new6, 1)
            changed = True
            print("  [ok] tcp.h: send_synack 补 syn_skb")

    if changed:
        wr(TH, s)


# ─────────────────────────────────────────────────────────────
# H. BIND_* 宏（上轮锚点在 inet_common.h 没中）
# ─────────────────────────────────────────────────────────────
def _secH():
    print("[H] BIND_* 宏")
    IH = "include/net/inet_common.h"
    s = rd(IH)
    if s is None:
        print("  [--] 无 inet_common.h")
        return
    if "BIND_FROM_BPF" in s:
        print("  [--] 已有")
        return
    # 直接追加到文件末尾（在 #endif 之前）
    block = """
/* kernel-bpf backport: bind() flags for the BPF bind hook (5.x) */
#ifndef BIND_FORCE_ADDRESS_NO_PORT
#define BIND_FORCE_ADDRESS_NO_PORT\t(1 << 1)
#endif
#ifndef BIND_FROM_BPF
#define BIND_FROM_BPF\t\t\t(1 << 2)
#endif
"""
    m = re.search(r"\n#endif[^\n]*\n?$", s)
    if m:
        s = s[:m.start()] + block + s[m.start():]
    else:
        s = s.rstrip() + "\n" + block
    wr(IH, s)
    print("  [ok] inet_common.h: 加 BIND_* 宏")


# ─────────────────────────────────────────────────────────────
# I. reuseport_lock / xdp 结构体
# ─────────────────────────────────────────────────────────────
def _secI():
    print("[I] reuseport_lock / xdp")
    # reuseport_lock 在 sock_reuseport.c 里是 static，reuseport_array.c 要用
    SRC = "net/core/sock_reuseport.c"
    s = rd(SRC)
    if s and "static DEFINE_SPINLOCK(reuseport_lock)" in s:
        s = s.replace("static DEFINE_SPINLOCK(reuseport_lock)",
                      "DEFINE_SPINLOCK(reuseport_lock);\nEXPORT_SYMBOL_GPL(reuseport_lock);")
        wr(SRC, s)
        print("  [ok] sock_reuseport.c: reuseport_lock 去 static + EXPORT")
    # 头文件声明
    SH = "include/net/sock_reuseport.h"
    h = rd(SH)
    if h and "extern spinlock_t reuseport_lock;" not in h:
        anchor = "extern int reuseport_alloc(struct sock *sk);"
        if anchor in h:
            h = h.replace(anchor, "extern spinlock_t reuseport_lock;\n\n" + anchor, 1)
            wr(SH, h)
            print("  [ok] sock_reuseport.h: 声明 reuseport_lock")

    # dev.c / test_run.c 的 xdp 结构体不完整 -> 补 net/xdp.h
    for f in ["net/core/dev.c", "net/bpf/test_run.c", "drivers/net/tun.c"]:
        t = rd(f)
        if t and "#include <net/xdp.h>" not in t and "struct xdp_buff" in t:
            m = re.search(r"(#include <net/[^>]+>\n)", t)
            if m:
                t = t[:m.end()] + "#include <net/xdp.h>\n" + t[m.end():]
            else:
                m = re.search(r"(#include <[^>]+>\n)", t)
                if m:
                    t = t[:m.end()] + "#include <net/xdp.h>\n" + t[m.end():]
            if "#include <net/xdp.h>" in t:
                wr(f, t)
                print("  [ok] %s: 加 net/xdp.h" % f)

    # xdp_do_generic_redirect 参数：4.14 是 3 参
    DEV = "net/core/dev.c"
    d = rd(DEV)
    if d:
        old = "xdp_do_generic_redirect(skb->dev, skb, xdp_prog);"
        if old in d:
            # 4.14 原型: (dev, skb, xdp_prog) —— 补丁可能改成 4 参
            pass
        # 若补丁调用 4 参，改回 3 参
        d2 = re.sub(r"xdp_do_generic_redirect\(([^,]+),\s*([^,]+),\s*([^,]+),\s*([^)]+)\)",
                    r"xdp_do_generic_redirect(\1, \2, \4)", d)
        if d2 != d:
            wr(DEV, d2)
            print("  [ok] dev.c: xdp_do_generic_redirect 4 -> 3 参")


# ─────────────────────────────────────────────────────────────
# J. 复合字面量 expected expression before 'struct'
# ─────────────────────────────────────────────────────────────
def _secJ():
    print("[J] 复合字面量")
    # 这个错误在 4.14 的 gnu89 下出现，通常是因为 (struct X){...} 被
    # 用在不适用的上下文。最稳的是把 filter.c 里的这类写法改成
    # 变量初始化。但改动面大，这里只统计并提示。
    for f in ["net/core/filter.c", "kernel/bpf/local_storage.c"]:
        s = rd(f)
        if s is None:
            continue
        cnt = len(re.findall(r"\(struct\s+\w+\s*\)\s*\{", s))
        if cnt:
            print("  [i] %s: %d 处复合字面量" % (f, cnt))

    # local_storage.c 的 map_value 相关：常见于 bpf_local_storage_data 复合字面量
    LS = "kernel/bpf/local_storage.c"
    s = rd(LS)
    if s:
        # 把 ((struct bpf_local_storage_elem){ ... }) 改成显式初始化较复杂，
        # 先尝试：给 gnu89 加 -fplan9-extensions 不现实。
        # 实际最简：把 "return (struct X){...};" 改成局部变量。
        pass


SECTIONS = [
    ("A-flow_dissector", _secA),
    ("B-sk_skb_cb", _secB),
    ("C-dsack_dups", _secC),
    ("D-ipv6_stub", _secD),
    ("E-fib6", _secE),
    ("F-tcp_cong", _secF),
    ("G-tcp_bpf", _secG),
    ("H-bind", _secH),
    ("I-reuseport_xdp", _secI),
    ("J-literal", _secJ),
]


def run_all():
    for name, fn in SECTIONS:
        try:
            fn()
        except Exception as e:
            print("  !! [%s] 异常: %s: %s" % (name, type(e).__name__, e))
            MISS.append("SECTION:%s" % name)


run_all()

print()
print("=== 修改文件: %d ===" % len(set(CHANGED)))
for f in sorted(set(CHANGED)):
    print("   %s" % f)
if MISS:
    print()
    print("!! 未命中 %d 项:" % len(MISS))
    for m in MISS:
        print("   %s" % m)
    sys.exit(1)
print("ci_fixes6: 完成")
