#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ci_fixes9.py —— 95 -> 64 后处理

核心发现（单点问题引发大片错误）：
  filter.c 里 10 处 "expected expression before 'struct'" 全部来自
  sizeof_field(struct X, member) —— 4.14 没有 sizeof_field，只有 FIELD_SIZEOF。

其它：
  A. sizeof_field -> FIELD_SIZEOF（定义宏 + 替换调用）
  B. bpf-netns.h enum 重复（net_namespace.h 重复 include）
  C. syscall.c:42 里我加过 bpf_raw_event_map，与 bpf.h 重复 -> 删掉
  D. bpf_trace.c: perf_event_read_local / group_send_sig_info 参数（上轮正则没匹配）
  E. tcp_cong / tcp_fastopen 签名冲突
  F. fib6_node 没有 nh_lwtstate/nh_gw/nh_dev（我上轮映射错了对象）
  G. net->bpf.links[type] 是指针，要用 ->
  H. compiler.h 的 do/while（static_assert 展开问题）
  I. tcp_make_synack / neigh_output / xdp_do_generic_redirect 参数
  J. devmap hlist 多余逗号 / BPF_PROG_TYPE_XDP_kern 不完整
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
# A. sizeof_field -> FIELD_SIZEOF  ★ 影响 10 处
# ─────────────────────────────────────────────────────────────
def _secA():
    print("[A] sizeof_field -> FIELD_SIZEOF")

    # A1. 在 include/linux/kernel.h 里定义 sizeof_field（4.14 没有）
    KH = "include/linux/kernel.h"
    s = rd(KH)
    if s and "define sizeof_field" not in s:
        # 插到 FIELD_SIZEOF 定义之后
        m = re.search(r"#define FIELD_SIZEOF\(t, f\)[^\n]*\n", s)
        block = ("\n/* kernel-bpf backport: 5.x 把 FIELD_SIZEOF 改名为 sizeof_field */\n"
                 "#ifndef sizeof_field\n"
                 "#define sizeof_field(TYPE, MEMBER) sizeof((((TYPE *)0)->MEMBER))\n"
                 "#endif\n")
        if m:
            s = s[:m.end()] + block + s[m.end():]
            wr(KH, s)
            print("  [ok] kernel.h: 定义 sizeof_field")
        else:
            MISS.append("kernel.h:FIELD_SIZEOF")
    elif s:
        print("  [--] sizeof_field 已定义")

    # A2. 确保 kernel/linux/kernel.h 被 filter.c 包含（一般已包含）
    FC = "net/core/filter.c"
    f = rd(FC)
    if f and "sizeof_field" in f and "#include <linux/kernel.h>" not in f:
        m = re.search(r"(#include <[^>]+>\n)", f)
        if m:
            f = f[:m.end()] + "#include <linux/kernel.h>\n" + f[m.end():]
            wr(FC, f)
            print("  [ok] filter.c: 加 linux/kernel.h")


# ─────────────────────────────────────────────────────────────
# B. bpf-netns.h enum 重复
# ─────────────────────────────────────────────────────────────
def _secB():
    print("[B] bpf-netns.h enum 重复")
    BN = "include/linux/bpf-netns.h"
    s = rd(BN)
    if s is None:
        print("  [--] 无 bpf-netns.h")
        return

    # B1. 加 include guard（补丁可能没加）
    if "#ifndef _BPF_NETNS_H" not in s:
        s = "/* SPDX-License-Identifier: GPL-2.0 */\n" \
            "#ifndef _BPF_NETNS_H\n#define _BPF_NETNS_H\n\n" + s + "\n#endif /* _BPF_NETNS_H */\n"
        print("  [ok] bpf-netns.h: 补 include guard")

    # B2. 若别处也定义了这个 enum（例如 netns/bpf.h 残留），删掉重复
    #     先确保 net_namespace.h 只 include 一次
    NN = "include/net/net_namespace.h"
    n = rd(NN)
    if n:
        cnt = n.count("#include <linux/bpf-netns.h>")
        if cnt > 1:
            # 只保留第一个
            first = n.find("#include <linux/bpf-netns.h>")
            head = n[:first + len("#include <linux/bpf-netns.h>")]
            tail = n[first + len("#include <linux/bpf-netns.h>"):]
            tail = tail.replace("#include <linux/bpf-netns.h>\n", "")
            n = head + tail
            wr(NN, n)
            print("  [ok] net_namespace.h: 去重 bpf-netns.h include")
        else:
            print("  [i] net_namespace.h include 次数: %d" % cnt)

    wr(BN, s)


# ─────────────────────────────────────────────────────────────
# C. syscall.c 里重复的 bpf_raw_event_map
# ─────────────────────────────────────────────────────────────
def _secC():
    print("[C] syscall.c bpf_raw_event_map 重复")
    SC = "kernel/bpf/syscall.c"
    s = rd(SC)
    if s is None:
        print("  [--] 无 syscall.c")
        return

    # 删掉我上轮在 syscall.c 里插入的 struct bpf_raw_event_map 定义
    m = re.search(
        r"/\*[^*]*5\.x struct bpf_raw_event_map[^*]*\*/\s*"
        r"struct bpf_raw_event_map \{.*?\n\} __aligned\(32\);\n", s, re.S)
    if m:
        s = s[:m.start()] + "/* kernel-bpf: bpf_raw_event_map 已移入 linux/bpf.h */\n" + s[m.end():]
        wr(SC, s)
        print("  [ok] syscall.c: 删除重复的 bpf_raw_event_map")
        return

    # 另一种形式
    m2 = re.search(r"struct bpf_raw_event_map \{.*?\n\} __aligned\(32\);\n", s, re.S)
    if m2:
        # 确认 bpf.h 里已经有了才删
        bh = rd("include/linux/bpf.h")
        if bh and "struct bpf_raw_event_map {" in bh:
            s = s[:m2.start()] + "/* kernel-bpf: bpf_raw_event_map 已移入 linux/bpf.h */\n" + s[m2.end():]
            wr(SC, s)
            print("  [ok] syscall.c: 删除重复定义")
        else:
            print("  [--] bpf.h 里没有，保留 syscall.c 的定义")
    else:
        print("  [--] 未找到重复定义")


# ─────────────────────────────────────────────────────────────
# D. bpf_trace.c 5.x API（上轮正则未匹配）
# ─────────────────────────────────────────────────────────────
def _secD():
    print("[D] bpf_trace.c 5.x API")
    BT = "kernel/trace/bpf_trace.c"
    s = rd(BT)
    if s is None:
        print("  [--] 无 bpf_trace.c")
        return
    changed = False

    # D1. perf_event_read_local: 3 参 -> 2 参
    #     各种写法：perf_event_read_local(e, &v, NULL) / (e, &v, &x)
    pats = [
        (r"perf_event_read_local\(([^,()]+),\s*&([A-Za-z_0-9]+),\s*NULL\)",
         r"perf_event_read_local(\1, &\2)"),
        (r"perf_event_read_local\(([^,()]+),\s*&([A-Za-z_0-9]+),\s*&[A-Za-z_0-9]+\)",
         r"perf_event_read_local(\1, &\2)"),
        (r"perf_event_read_local\(([^,()]+),\s*([A-Za-z_0-9>\.\-]+),\s*NULL\)",
         r"perf_event_read_local(\1, \2)"),
    ]
    for pat, rep in pats:
        s2 = re.sub(pat, rep, s)
        if s2 != s:
            s = s2
            changed = True
    if changed:
        print("  [ok] bpf_trace.c: perf_event_read_local 降为 2 参")

    # D2. group_send_sig_info: 5 参 -> 3 参
    s2 = re.sub(
        r"group_send_sig_info\(([^,()]+),\s*([^,()]+),\s*([^,()]+),\s*[^,()]+,\s*[^)]+\)",
        r"group_send_sig_info(\1, \2, \3)", s)
    if s2 != s:
        s = s2
        changed = True
        print("  [ok] bpf_trace.c: group_send_sig_info 降为 3 参")

    if changed:
        wr(BT, s)


# ─────────────────────────────────────────────────────────────
# E. tcp_cong / tcp_fastopen 签名冲突
# ─────────────────────────────────────────────────────────────
def _secE():
    print("[E] tcp_cong / fastopen 签名")
    TH = "include/net/tcp.h"
    s = rd(TH)
    if s is None:
        return
    changed = False

    # E1. tcp_ca_get_key_by_name：确保只有 2 参版本
    s = re.sub(r"u32 tcp_ca_get_key_by_name\(const char \*name\);",
               "u32 tcp_ca_get_key_by_name(const char *name, bool *ecn_ca);", s)

    # E2. tcp_set_default_congestion_control: 4.14 是 (name, bool load)
    s = re.sub(
        r"int tcp_set_default_congestion_control\(const char \*name\);",
        "int tcp_set_default_congestion_control(const char *name, bool load);", s)

    # E3. tcp_get_default_congestion_control: 4.14 是 (char *name)
    s = re.sub(
        r"void tcp_get_default_congestion_control\(char \*name\);",
        "void tcp_get_default_congestion_control(char *name);", s)

    if s != rd(TH):
        wr(TH, s)
        changed = True
        print("  [ok] tcp.h: cong 系列签名对齐")

    # E4. sysctl_net_ipv4.c 的调用补参数
    S = "net/ipv4/sysctl_net_ipv4.c"
    t = rd(S)
    if t:
        t2 = re.sub(r"tcp_set_default_congestion_control\(([^,()]+)\)",
                    r"tcp_set_default_congestion_control(\1, false)", t)
        t2 = re.sub(r"tcp_get_default_congestion_control\(([^,()]+)\)",
                    r"tcp_get_default_congestion_control(\1)", t2)
        if t2 != t:
            wr(S, t2)
            print("  [ok] sysctl_net_ipv4.c: cong 调用补参数")

    # E5. tcp_fastopen_cache_get: 5 参版本
    F = "net/ipv4/tcp_metrics.c"
    f = rd(F)
    if f and "tcp_fastopen_cache_get(struct sock *sk, u16 *mss," in f:
        # 定义是 5 参，调用点补
        pass


# ─────────────────────────────────────────────────────────────
# F. fib6_node 没有 nh_* 成员（上轮把 fib_nh 的映射套到了 fib6_node）
# ─────────────────────────────────────────────────────────────
def _secF():
    print("[F] fib6_node 字段")
    FC = "net/core/filter.c"
    s = rd(FC)
    if s is None:
        return

    # 错误: struct fib6_node 没有 nh_lwtstate/nh_gw/nh_dev
    # 4.14 的 rt6_info 里是 rt6i_node（fib6_node*），而 nh_* 属于 fib_nh。
    # 补丁的 bpf_ipv6_fib_lookup 是按 5.x 写的，需要改用 4.14 路径。
    # 最简：把 f6i->rt6i_node->nh_xxx 改成 f6i->rt6i_node->fib6_nh.nh_xxx?
    # 4.14 的 fib6_node 没有 fib6_nh。真正可用的等价信息在 rt6_info->rt6i_gateway。
    subs = [
        ("f6i->rt6i_node->nh_lwtstate", "f6i->rt6i_lwtstate"),
        ("f6i->rt6i_node->nh_gw", "(*(struct in6_addr *)&f6i->rt6i_gateway)"),
        ("f6i->rt6i_node->nh_dev", "f6i->rt6i_dev"),
    ]
    changed = False
    for old, new in subs:
        if old in s:
            s = s.replace(old, new)
            changed = True
    if changed:
        wr(FC, s)
        print("  [ok] filter.c: fib6_node nh_* -> rt6i_*")


# ─────────────────────────────────────────────────────────────
# G. net->bpf.links[type] 是指针
# ─────────────────────────────────────────────────────────────
def _secG():
    print("[G] net->bpf.links[] 指针访问")
    for f in ["kernel/bpf/net_namespace.c", "kernel/bpf/syscall.c"]:
        s = rd(f)
        if s is None:
            continue
        # rcu_dereference_protected(net->bpf.links[type], ...) 之后用 . 访问
        s2 = s.replace("net->bpf.links[type].", "net->bpf.links[type]->")
        s2 = s2.replace("net->bpf.progs[type].", "net->bpf.progs[type]->")
        if s2 != s:
            wr(f, s2)
            print("  [ok] %s: links/progs 指针访问" % f)
            break


# ─────────────────────────────────────────────────────────────
# H. compiler.h do/while
# ─────────────────────────────────────────────────────────────
def _secH():
    print("[H] compiler.h static_assert")
    BB = "include/linux/build_bug.h"
    s = rd(BB)
    if s is None:
        print("  [--] 无 build_bug.h")
        return

    # 确保 static_assert 用 _Static_assert，而不是 BUILD_BUG_ON
    if "define static_assert(expr, ...)" in s and "BUILD_BUG_ON" in s.split("define static_assert")[1][:100]:
        s = re.sub(
            r"# define static_assert\(expr, \.\.\.\)[^\n]*\n(?:[^\n]*\n)?",
            "# define static_assert(expr, ...) \\\n"
            "\t_Static_assert(expr, \"\" __VA_ARGS__)\n", s, count=1)
        wr(BB, s)
        print("  [ok] build_bug.h: static_assert -> _Static_assert")
    elif "_Static_assert" in s:
        print("  [--] 已是 _Static_assert")
    else:
        # 没有定义，补一个
        s = s.rstrip() + ("\n\n#ifndef static_assert\n"
                          "# define static_assert(expr, ...) \\\n"
                          "\t_Static_assert(expr, \"\" __VA_ARGS__)\n"
                          "#endif\n")
        wr(BB, s)
        print("  [ok] build_bug.h: 补 static_assert -> _Static_assert")


# ─────────────────────────────────────────────────────────────
# I. 参数个数
# ─────────────────────────────────────────────────────────────
def _secI():
    print("[I] 参数个数")
    # I1. tcp_make_synack 调用补 syn_skb
    for f in ["net/ipv4/tcp_ipv4.c", "net/ipv6/tcp_ipv6.c"]:
        s = rd(f)
        if s is None:
            continue
        s2 = re.sub(
            r"tcp_make_synack\(([^;]*?synack_type)\)",
            r"tcp_make_synack(\1, NULL)", s)
        if s2 != s:
            wr(f, s2)
            print("  [ok] %s: tcp_make_synack 补 NULL" % f)

    # I2. neigh_output 2 参调用 -> 3 参
    s = rd("net/ipv4/ip_output.c")
    if s:
        s2 = re.sub(r"neigh_output\(([^,()]+),\s*([^,()]+)\)",
                    r"neigh_output(\1, \2, false)", s)
        if s2 != s:
            wr("net/ipv4/ip_output.c", s2)
            print("  [ok] ip_output.c: neigh_output 补 skip_cache")

    # I3. xdp_do_generic_redirect 3 参（4.14 原型）
    s = rd("net/core/dev.c")
    if s:
        # 4.14: (dev, skb, xdp_prog)
        s2 = re.sub(r"xdp_do_generic_redirect\(([^;]*?),\s*([^,()]+),\s*([^,()]+),\s*([^)]+)\)",
                    r"xdp_do_generic_redirect(\1, \2, \3)", s)
        if s2 != s:
            wr("net/core/dev.c", s2)
            print("  [ok] dev.c: xdp_do_generic_redirect 4 -> 3")


# ─────────────────────────────────────────────────────────────
# J. 其它
# ─────────────────────────────────────────────────────────────
def _secJ():
    print("[J] 其它")
    # J1. devmap hlist 多余逗号
    DM = "kernel/bpf/devmap.c"
    s = rd(DM)
    if s:
        s2 = s.replace("hlist_for_each_entry_rcu(dev, head, index_hlist,)",
                       "hlist_for_each_entry_rcu(dev, head, index_hlist)")
        s2 = re.sub(r"(hlist_for_each_entry_rcu\([^)]+),\s*\)", r"\1)", s2)
        if s2 != s:
            wr(DM, s2)
            print("  [ok] devmap.c: hlist 去多余逗号")

    # J2. BPF_PROG_TYPE_XDP_kern 不完整 -> struct xdp_buff 前向声明
    BH = "include/linux/bpf.h"
    b = rd(BH)
    if b and "struct xdp_buff;" not in b:
        anchor = "#include <uapi/linux/bpf.h>"
        b = b.replace(anchor, anchor + "\n\nstruct xdp_buff;", 1)
        wr(BH, b)
        print("  [ok] bpf.h: 前向声明 struct xdp_buff")

    # J3. events/xdp.h _bpf_dtab_netdev 重复
    TX = "include/trace/events/xdp.h"
    t = rd(TX)
    if t:
        defs = re.findall(r"struct _bpf_dtab_netdev \{.*?\n\};", t, re.S)
        if len(defs) > 1:
            for d in defs[1:]:
                t = t.replace(d, "", 1)
            wr(TX, t)
            print("  [ok] events/xdp.h: 删除重复 _bpf_dtab_netdev")

    # J4. local_storage.c expected expression before 'struct'
    LS = "kernel/bpf/local_storage.c"
    l = rd(LS)
    if l:
        # 常见: (struct bpf_local_storage_data){...} 复合字面量
        # gnu11 应该已经支持；如果还报错，可能是 struct 未定义
        cnt = len(re.findall(r"\(struct\s+\w+\s*\)\s*\{", l))
        if cnt:
            print("  [i] local_storage.c 有 %d 处复合字面量（gnu11 应支持）" % cnt)


SECTIONS = [
    ("A-sizeof_field", _secA),
    ("B-netns", _secB),
    ("C-raw_event", _secC),
    ("D-bpf_trace", _secD),
    ("E-tcp_cong", _secE),
    ("F-fib6", _secF),
    ("G-net_bpf", _secG),
    ("H-static_assert", _secH),
    ("I-args", _secI),
    ("J-misc", _secJ),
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
print("ci_fixes9: 完成")
