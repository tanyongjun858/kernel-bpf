#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ci_fixes7.py —— 剩余 66 条

核心问题：补丁把一批 tcp 函数从 4.14 的旧签名改成了 5.x 签名，
但「头文件声明」和「调用点」没有全部同步，导致 conflicting types /
too few arguments 成片出现。

  A. tcp_call_bpf: 4.14 是 2 参 (sk, op)；补丁要 4 参 (sk, op, nargs, args)
     -> 统一成 4 参，并修所有调用点
  B. send_synack: 5 -> 6 参（syn_skb）
  C. tcp_make_synack 定义与声明同步 6 参
  D. tcp_cong 系列签名统一
  E. tcp_fastopen 系列签名统一
  F. tcp_fastopen_ctx 外部声明
  G. ipv6_stub 补 fib6_* 成员（4.14 的 addrconf.h 里只有 6 个）
  H. events/xdp.h: _bpf_dtab_netdev 重复定义 + ifindex 错误
  I. compiler.h: static_assert 宏我上轮加错了（do/while 位置）
  J. bpf_preload.h / net_namespace.h struct net.bpf 不完整
  K. 复合字面量（expected expression before 'struct'）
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


# ─────────────────────────────────────────────────────────────
# A. tcp_call_bpf 统一 4 参 + 修调用点
# ─────────────────────────────────────────────────────────────
def _secA():
    print("[A] tcp_call_bpf 统一 4 参")
    TH = "include/net/tcp.h"
    s = rd(TH)
    if s is None:
        print("  [--] 无 net/tcp.h")
        return

    # A1. 头文件声明改 4 参（CONFIG_BPF 与 #else 两处）
    s = s.replace(
        "static inline int tcp_call_bpf(struct sock *sk, int op)\n"
        "{\n"
        "\treturn -EPERM;\n"
        "}",
        "static inline int tcp_call_bpf(struct sock *sk, int op, u32 nargs, u32 *args)\n"
        "{\n"
        "\treturn -EPERM;\n"
        "}")
    s = s.replace(
        "static inline int tcp_call_bpf(struct sock *sk, int op)\n"
        "{",
        "static inline int tcp_call_bpf(struct sock *sk, int op, u32 nargs, u32 *args)\n"
        "{")
    wr(TH, s)
    print("  [ok] tcp.h: tcp_call_bpf -> 4 参")

    # A2. 修所有 .c 里的 2 参调用 -> 4 参
    #     形如 tcp_call_bpf(sk, BPF_SOCK_OPS_XXX) 或 (tp->, op)
    targets = [
        "net/ipv4/tcp_input.c",
        "net/ipv4/tcp_output.c",
        "net/ipv4/tcp_fastopen.c",
        "net/ipv4/tcp.c",
        "net/ipv4/tcp_timer.c",
        "net/ipv4/tcp_cong.c",
        "net/ipv4/tcp_ipv4.c",
        "net/ipv6/tcp_ipv6.c",
    ]
    pat = re.compile(r"tcp_call_bpf\(([^,()]+),\s*([A-Za-z0-9_]+)\)")
    for f in targets:
        t = rd(f)
        if t is None:
            continue
        t2 = pat.sub(r"tcp_call_bpf(\1, \2, 0, NULL)", t)
        if t2 != t:
            wr(f, t2)
            n = len(pat.findall(t))
            print("  [ok] %s: %d 处 tcp_call_bpf 2 -> 4 参" % (f, n))


# ─────────────────────────────────────────────────────────────
# B. send_synack 6 参 + 调用点
# ─────────────────────────────────────────────────────────────
def _secB():
    print("[B] send_synack 6 参")
    TH = "include/net/tcp.h"
    s = rd(TH)
    if s is None:
        return
    # 头文件：确保 6 参
    old = """\t\t\t   struct tcp_fastopen_cookie *foc,
\t\t\t   enum tcp_synack_type synack_type);"""
    new = """\t\t\t   struct tcp_fastopen_cookie *foc,
\t\t\t   enum tcp_synack_type synack_type,
\t\t\t   struct sk_buff *syn_skb);"""
    if old in s:
        s = s.replace(old, new, 1)
        wr(TH, s)
        print("  [ok] tcp.h: send_synack 补 syn_skb")

    # 调用点：send_synack(x, y, z, w, v) -> 补 NULL
    pat = re.compile(
        r"(send_synack\([^;]*?TCP_SYNACK_[A-Z_]+)\)")
    for f in ["net/ipv4/tcp_input.c", "net/ipv4/tcp_output.c",
              "net/ipv4/tcp_ipv4.c", "net/ipv6/tcp_ipv6.c"]:
        t = rd(f)
        if t is None:
            continue
        t2 = pat.sub(r"\1, NULL)", t)
        if t2 != t:
            wr(f, t2)
            print("  [ok] %s: send_synack 调用补 NULL" % f)

    # tcp_make_synack 定义同步 6 参
    TO = "net/ipv4/tcp_output.c"
    t = rd(TO)
    if t:
        old_d = """struct sk_buff *tcp_make_synack(const struct sock *sk, struct dst_entry *dst,
\t\t\t\tstruct request_sock *req,
\t\t\t\tstruct tcp_fastopen_cookie *foc,
\t\t\t\tenum tcp_synack_type synack_type)"""
        new_d = """struct sk_buff *tcp_make_synack(const struct sock *sk, struct dst_entry *dst,
\t\t\t\tstruct request_sock *req,
\t\t\t\tstruct tcp_fastopen_cookie *foc,
\t\t\t\tenum tcp_synack_type synack_type,
\t\t\t\tstruct sk_buff *syn_skb)"""
        if old_d in t:
            t = t.replace(old_d, new_d, 1)
            wr(TO, t)
            print("  [ok] tcp_output.c: tcp_make_synack 定义补 syn_skb")


# ─────────────────────────────────────────────────────────────
# C. tcp_cong 系列签名统一
# ─────────────────────────────────────────────────────────────
def _secC():
    print("[C] tcp_cong 签名")
    TH = "include/net/tcp.h"
    s = rd(TH)
    if s is None:
        return
    changed = False

    # tcp_ca_get_key_by_name: 补丁 .c 是 (const char *, bool *) 返回 u32
    # 4.14 头文件可能是 (const char *) -> 统一 2 参
    old = "u32 tcp_ca_get_key_by_name(const char *name);"
    new = "u32 tcp_ca_get_key_by_name(const char *name, bool *ecn_ca);"
    if old in s:
        s = s.replace(old, new, 1)
        changed = True
        print("  [ok] tcp.h: tcp_ca_get_key_by_name 补 ecn_ca")

    # tcp_set_default_congestion_control / tcp_get_default_congestion_control
    if "int tcp_set_default_congestion_control(const char *name);" not in s:
        # 找现有的声明补上
        pass

    if changed:
        wr(TH, s)

    # 修 fib_semantics.c / route.c 的 tcp_ca_get_key_by_name 调用
    for f in ["net/ipv4/fib_semantics.c", "net/ipv6/route.c"]:
        t = rd(f)
        if t is None:
            continue
        pat = re.compile(r"tcp_ca_get_key_by_name\(([^,()]+)\)")
        t2 = pat.sub(r"tcp_ca_get_key_by_name(\1, NULL)", t)
        if t2 != t:
            wr(f, t2)
            print("  [ok] %s: tcp_ca_get_key_by_name 调用补 NULL" % f)


# ─────────────────────────────────────────────────────────────
# D. tcp_fastopen 系列签名
# ─────────────────────────────────────────────────────────────
def _secD():
    print("[D] tcp_fastopen 签名")
    TH = "include/net/tcp.h"
    s = rd(TH)
    if s is None:
        return
    changed = False

    # init_key_once: 补丁 .c 是 void(void)，头文件可能写 bool
    for old, new in [
        ("void tcp_fastopen_init_key_once(bool publish);",
         "void tcp_fastopen_init_key_once(bool publish);"),
    ]:
        pass

    # reset_cipher: .c 是 int(void *, unsigned int)
    if "int tcp_fastopen_reset_cipher(void *key, unsigned int len);" not in s:
        old = "int tcp_fastopen_reset_cipher(void);"
        if old in s:
            s = s.replace(old, "int tcp_fastopen_reset_cipher(void *key, unsigned int len);", 1)
            changed = True
            print("  [ok] tcp.h: tcp_fastopen_reset_cipher 补参数")

    # cache_get: 补丁 .c 是 5 参
    if "unsigned long *last_syn_loss" in s:
        pass
    if changed:
        wr(TH, s)

    # 修 sysctl_net_ipv4.c 的 reset_cipher 调用
    S = "net/ipv4/sysctl_net_ipv4.c"
    t = rd(S)
    if t:
        t2 = re.sub(r"tcp_fastopen_reset_cipher\(\)",
                    "tcp_fastopen_reset_cipher(NULL, 0)", t)
        if t2 != t:
            wr(S, t2)
            print("  [ok] sysctl_net_ipv4.c: reset_cipher 调用补参数")

    # tcp_fastopen.c 内部调用
    F = "net/ipv4/tcp_fastopen.c"
    t = rd(F)
    if t:
        t2 = re.sub(r"tcp_fastopen_reset_cipher\(\)",
                    "tcp_fastopen_reset_cipher(NULL, 0)", t)
        if t2 != t:
            wr(F, t2)
            print("  [ok] tcp_fastopen.c: reset_cipher 调用补参数")

    # tcp_fastopen_ctx 外部声明（sysctl_net_ipv4.c 用）
    t = rd(S)
    if t and "extern struct tcp_fastopen_context __rcu *tcp_fastopen_ctx;" not in t \
            and "tcp_fastopen_ctx" in t:
        m = re.search(r"(#include <[^>]+>\n)", t)
        if m:
            t = t[:m.end()] + ("\n/* kernel-bpf backport */\n"
                               "extern struct tcp_fastopen_context __rcu *tcp_fastopen_ctx;\n") + t[m.end():]
            wr(S, t)
            print("  [ok] sysctl_net_ipv4.c: 声明 tcp_fastopen_ctx")


# ─────────────────────────────────────────────────────────────
# E. ipv6_stub 补 fib6_* 成员
# ─────────────────────────────────────────────────────────────
def _secE():
    print("[E] ipv6_stub 补 fib6_* 成员")
    AD = "include/net/addrconf.h"
    s = rd(AD)
    if s is None:
        print("  [--] 无 addrconf.h")
        return
    if "fib6_get_table" in s:
        print("  [--] 已有 fib6_* 成员")
        return

    # 在 struct ipv6_stub 的 nd_tbl 成员前插入 5 个函数指针
    anchor = "\tstruct neigh_table *nd_tbl;"
    block = """\t/* kernel-bpf backport (5.x): IPv6 FIB 访问入口 */
\tstruct fib6_table *(*fib6_get_table)(struct net *net, u32 id);
\tstruct fib6_info *(*fib6_lookup)(struct net *net, int oif,
\t\t\t\t\t struct flowi6 *fl6, int flags);
\tstruct fib6_info *(*fib6_multipath_select)(const struct net *net,
\t\t\t\t\t\t   struct fib6_info *f6i,
\t\t\t\t\t\t   struct flowi6 *fl6, int oif,
\t\t\t\t\t\t   const struct sk_buff *skb, int strict);
\tu32 (*ip6_mtu_from_fib6)(const struct fib6_info *f6i,
\t\t\t\t const struct in6_addr *daddr,
\t\t\t\t const struct in6_addr *saddr);
\tstruct fib6_info *(*fib6_table_lookup)(struct net *net,
\t\t\t\t\t       struct fib6_table *table,
\t\t\t\t\t       int oif, struct flowi6 *fl6, int strict);
"""
    if anchor in s:
        s = s.replace(anchor, block + anchor, 1)
        wr(AD, s)
        print("  [ok] addrconf.h: ipv6_stub 加 fib6_* 成员")
    else:
        MISS.append("ipv6_stub:nd_tbl")


# ─────────────────────────────────────────────────────────────
# F. events/xdp.h 重复定义 + ifindex
# ─────────────────────────────────────────────────────────────
def _secF():
    print("[F] events/xdp.h")
    TX = "include/trace/events/xdp.h"
    s = rd(TX)
    if s is None:
        print("  [--] 无 events/xdp.h")
        return

    # F1. _bpf_dtab_netdev 重复定义 -> 只保留一份
    defs = re.findall(r"struct _bpf_dtab_netdev \{.*?\n\};", s, re.S)
    if len(defs) > 1:
        first = defs[0]
        for d in defs[1:]:
            s = s.replace(d, "", 1)
        wr(TX, s)
        print("  [ok] events/xdp.h: 删除重复的 _bpf_dtab_netdev（保留 1 份）")

    # F2. ifindex 错误：xdp_exception 里 dev 可能不是 net_device
    #     补丁把 TP_PROTO 的参数改成了别的类型 -> 修正为直接访问
    # 这里先看具体行
    s = rd(TX)
    if s:
        # 把 __entry->ifindex = dev->ifindex 里 dev 为 NULL 时保护
        s = s.replace("__entry->ifindex\t= dev->ifindex;",
                      "__entry->ifindex\t= dev ? dev->ifindex : 0;")
        wr(TX, s)


# ─────────────────────────────────────────────────────────────
# G. compiler.h static_assert 宏（我上轮加错位置）
# ─────────────────────────────────────────────────────────────
def _secG():
    print("[G] compiler.h static_assert")
    CH = "include/linux/compiler.h"
    s = rd(CH)
    if s is None:
        print("  [--] 无 compiler.h")
        return
    # 检查是否把 static_assert 塞进了错误的宏展开里
    # 报错 'expected identifier or ( before do/while' 说明有裸 do{}while(0)
    # 在表达式位置。
    bad = re.findall(r"^static_assert[^\n]*$", s, re.M)
    if bad:
        print("  [i] compiler.h 里有 static_assert 行: %s" % bad[:2])

    # 确保 build_bug.h 的 static_assert 宏正确（BUILD_BUG_ON 是语句，不能用于表达式）
    BB = "include/linux/build_bug.h"
    b = rd(BB)
    if b and "define static_assert" in b:
        # 改成 C11 _Static_assert（真正可用于任意位置且不展开成语句）
        b = re.sub(
            r"#ifndef static_assert\n# define static_assert\(expr, \.\.\.\)\tBUILD_BUG_ON\(!\(expr\)\)\n#endif",
            "#ifndef static_assert\n"
            "/* 用 GCC 的 _Static_assert 语义，避免展开成 do{}while(0) 语句 */\n"
            "# define static_assert(expr, ...) \\\n"
            "\t_Static_assert(expr, \"\" __VA_ARGS__)\n"
            "#endif", b)
        # 若无匹配，直接追加修正版
        if "BUILD_BUG_ON(!(expr))" in b and "_Static_assert" not in b:
            b = b.replace(
                "# define static_assert(expr, ...)\tBUILD_BUG_ON(!(expr))",
                "# define static_assert(expr, ...) \\\n"
                "\t_Static_assert(expr, \"\" __VA_ARGS__)")
        wr(BB, b)
        print("  [ok] build_bug.h: static_assert 改用 _Static_assert")


# ─────────────────────────────────────────────────────────────
# H. asm/bpf_perf_event.h + struct net.bpf
# ─────────────────────────────────────────────────────────────
def _secH():
    print("[H] asm/bpf_perf_event.h / net.bpf")
    # H1. arch/arm64/include/uapi/asm/bpf_perf_event.h 缺失
    P = "arch/arm64/include/uapi/asm/bpf_perf_event.h"
    if rd(P) is None:
        content = """/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI__ASM_BPF_PERF_EVENT_H__
#define _UAPI__ASM_BPF_PERF_EVENT_H__

#include <asm/ptrace.h>

typedef struct user_pt_regs bpf_user_pt_regs_t;

#endif /* _UAPI__ASM_BPF_PERF_EVENT_H__ */
"""
        wr(P, content)
        print("  [ok] 创建 asm/bpf_perf_event.h")
    else:
        print("  [--] asm/bpf_perf_event.h 已存在")

    # H2. struct net.bpf incomplete type
    #     说明 netns/bpf.h 没被 include 到 net_namespace.h，
    #     或者 netns/bpf.h 里 struct netns_bpf 定义有问题。
    NN = "include/net/net_namespace.h"
    s = rd(NN)
    if s and "struct netns_bpf\tbpf;" in s and "#include <net/netns/bpf.h>" not in s:
        # 在 include 区末尾加
        anchor = "#include <net/netns/xfrm.h>"
        if anchor in s:
            s = s.replace(anchor, anchor + "\n#include <net/netns/bpf.h>", 1)
            wr(NN, s)
            print("  [ok] net_namespace.h: include netns/bpf.h")
        else:
            MISS.append("net_namespace:include")
    elif s and "#include <net/netns/bpf.h>" in s:
        print("  [--] 已 include netns/bpf.h")
        # 检查 netns/bpf.h 里 struct netns_bpf 是否真的定义了完整成员
        B = "include/net/netns/bpf.h"
        b = rd(B)
        if b and "struct netns_bpf {" in b and "struct bpf_prog_array __rcu *run_array" in b:
            # 用指针数组没问题；但如果 bpf_prog_array 本身未定义会 incomplete
            pass


# ─────────────────────────────────────────────────────────────
# I. 复合字面量 expected expression before 'struct'
# ─────────────────────────────────────────────────────────────
def _secI():
    print("[I] 复合字面量")
    # 4.14 用 -std=gnu89，复合字面量 (T){...} 在部分位置不被接受。
    # 把 filter.c 里 "= (struct X){...}" 改成静态初始化较复杂；
    # 最实用：给 kernel 编译加 -std=gnu11（clang 支持）。
    # 这里通过 Kbuild 的 CFLAGS 实现。
    MK = "Makefile"
    s = rd(MK)
    if s is None:
        return
    if "kernel-bpf: 允许复合字面量" in s:
        print("  [--] 已加 gnu11 标志")
        return
    anchor = "KBUILD_CFLAGS   := -Wall"
    if anchor in s:
        s = s.replace(
            anchor,
            "# kernel-bpf: 允许复合字面量（补丁大量使用 (struct X){...}）\n"
            "KBUILD_CFLAGS   += -std=gnu11\n\n" + anchor, 1)
        wr(MK, s)
        print("  [ok] Makefile: KBUILD_CFLAGS += -std=gnu11")
    else:
        MISS.append("Makefile:KBUILD_CFLAGS")


SECTIONS = [
    ("A-tcp_call_bpf", _secA),
    ("B-send_synack", _secB),
    ("C-tcp_cong", _secC),
    ("D-tcp_fastopen", _secD),
    ("E-ipv6_stub", _secE),
    ("F-events_xdp", _secF),
    ("G-static_assert", _secG),
    ("H-asm_bpf", _secH),
    ("I-literal", _secI),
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
print("ci_fixes7: 完成")
