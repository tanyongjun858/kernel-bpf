#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ci_fixes4.py —— 处理 make -k 第二轮暴露的错误（filter.c 88 条等）

上一轮 ci_fixes3 解锁了 net_namespace.c，但引入了两个新问题：
  1. static_assert() 在 4.14 不存在 -> filter.c:85 炸，连带 88 个错误
  2. netns/bpf.h 在 include 链上 include 了 bpf.h -> 循环依赖

本脚本：
  A. static_assert -> BUILD_BUG_ON（这是 filter.c 88 条错误的根因）
  B. filter.c 补 net/xdp.h（xdp_buff / xdp_frame 完整定义）
  C. ndo_get_peer_dev 钩子缺失
  D. neigh_output 2 参 -> 补补丁要求的 3 参
  E. net.net_cookie 字段
  F. icsk_delack_max / icsk_rto_min 字段
  G. bpf_flow_dissector / saved_syn / sk_skb_cb 前向声明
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


def ensure_include(rel, header, after_any=True):
    """确保 rel 里 include 了 header。"""
    s = rd(rel)
    if s is None:
        return False
    if header in s:
        return True
    m = re.search(r"(#include <[^>]+>\n)", s)
    if not m:
        return False
    s = s[:m.end()] + header + "\n" + s[m.end():]
    wr(rel, s)
    return True


# ─────────────────────────────────────────────────────────────
# A. static_assert -> BUILD_BUG_ON  ★这是 filter.c 88 条错误的根因
# ─────────────────────────────────────────────────────────────
def _secA():
    print("[A] static_assert -> BUILD_BUG_ON")

    # A1. 全局提供 static_assert 宏（放 build_bug.h，最合适）
    BB = "include/linux/build_bug.h"
    s = rd(BB)
    if s is None:
        print("  [--] build_bug.h 不存在")
    elif "define static_assert" in s:
        print("  [--] 已有 static_assert")
    else:
        s = s.rstrip()
        if not s.endswith("\n"):
            s += "\n"
        s += """
/* kernel-bpf backport: 4.14 没有 static_assert (5.1+)，给个等价物。
 * 用法与 C11 一致: static_assert(cond, "msg");
 * 实现成编译期断言，msg 用不上但保留以兼容调用点。 */
#ifndef static_assert
# define static_assert(expr, ...)	BUILD_BUG_ON(!(expr))
#endif
"""
        wr(BB, s)
        print("  [ok] build_bug.h: 加 static_assert 宏")

    # A2. 确保 build_bug.h 被 include（通过 linux/bug.h 链）
    BUG = "include/linux/bug.h"
    b = rd(BUG)
    if b and "build_bug.h" not in b:
        b = b.rstrip() + "\n\n#include <linux/build_bug.h>\n"
        wr(BUG, b)
        print("  [ok] bug.h: include build_bug.h")


# ─────────────────────────────────────────────────────────────
# B. filter.c 补 net/xdp.h（xdp_buff / xdp_frame 完整定义）
# ─────────────────────────────────────────────────────────────
def _secB():
    print("[B] filter.c 补 net/xdp.h")
    FC = "net/core/filter.c"
    s = rd(FC)
    if s is None:
        print("  [--] 无 filter.c")
        return
    if "#include <net/xdp.h>" in s:
        print("  [--] 已有 net/xdp.h")
    else:
        m = re.search(r"#include <net/[^>]+>\n", s)
        if m:
            s = s[:m.end()] + "#include <net/xdp.h>\n" + s[m.end():]
            wr(FC, s)
            print("  [ok] filter.c: 加 net/xdp.h")
        else:
            MISS.append("filter.c:xdp.h")

    # B2. bpf_flow_dissector 完整定义（可能缺）
    BH = "include/linux/bpf.h"
    h = rd(BH)
    if h and "struct bpf_flow_dissector {" not in h:
        # 在 bpf_flow_keys 附近补
        anchor = "struct bpf_flow_keys {"
        flow = """
/* kernel-bpf backport: flow dissector BPF context (5.x) */
struct bpf_flow_dissector {
\tstruct bpf_flow_keys\t*flow_keys;
\tconst struct sk_buff\t*skb;
\tconst void\t\t*data;
\tconst void\t\t*data_end;
};
"""
        if anchor in h:
            h = h.replace(anchor, flow + "\n" + anchor, 1)
            wr(BH, h)
            print("  [ok] bpf.h: 加 struct bpf_flow_dissector")


# ─────────────────────────────────────────────────────────────
# C. ndo_get_peer_dev
# ─────────────────────────────────────────────────────────────
def _secC():
    print("[C] ndo_get_peer_dev")
    ND = "include/linux/netdevice.h"
    s = rd(ND)
    if s is None:
        print("  [--] 无 netdevice.h")
        return
    if "ndo_get_peer_dev" in s:
        print("  [--] 已有 ndo_get_peer_dev")
        return
    # 插到 net_device_ops 的末尾钩子附近
    anchor = "\tint\t\t\t(*ndo_xdp)(struct net_device *dev,"
    if anchor in s:
        s = s.replace(
            anchor,
            "\t/* kernel-bpf backport: VRF peer device lookup (5.x) */\n"
            "\tstruct net_device *\t(*ndo_get_peer_dev)(const struct net_device *dev);\n"
            + anchor, 1)
        wr(ND, s)
        print("  [ok] netdevice.h: 加 ndo_get_peer_dev")
    else:
        MISS.append("netdevice:ndo_xdp")


# ─────────────────────────────────────────────────────────────
# D. neigh_output 签名
# ─────────────────────────────────────────────────────────────
def _secD():
    print("[D] neigh_output")
    NH = "include/net/neighbour.h"
    s = rd(NH)
    if s is None:
        print("  [--] 无 neighbour.h")
        return
    # 4.14: neigh_output(n, skb)；补丁可能改成 3 参 (n, skb, is_cache)
    if "neigh_output(struct neighbour *n, struct sk_buff *skb," in s:
        print("  [--] 已是 3 参")
        return
    old = "static inline int neigh_output(struct neighbour *n, struct sk_buff *skb)"
    new = ("static inline int neigh_output(struct neighbour *n, struct sk_buff *skb,\n"
           "\t\t\t   bool skip_cache)")
    if old in s:
        s = s.replace(old, new, 1)
        # 函数体里忽略 skip_cache
        s = s.replace("\tconst struct hh_cache *hh = &n->hh;",
                      "\tconst struct hh_cache *hh = &n->hh;\n"
                      "\t(void)skip_cache;", 1)
        wr(NH, s)
        print("  [ok] neighbour.h: neigh_output 加 skip_cache 参数")
    else:
        MISS.append("neighbour:neigh_output")


# ─────────────────────────────────────────────────────────────
# E. net.net_cookie
# ─────────────────────────────────────────────────────────────
def _secE():
    print("[E] net.net_cookie")
    NN = "include/net/net_namespace.h"
    s = rd(NN)
    if s is None:
        print("  [--] 无 net_namespace.h")
        return
    if "net_cookie" in s:
        print("  [--] 已有 net_cookie")
        return
    # 在 struct net 里加
    m = re.search(r"(struct net \{\n)", s)
    if m:
        s = s[:m.end()] + "\tu64\t\t\tnet_cookie;\t/* kernel-bpf backport (5.x) */\n" + s[m.end():]
        wr(NN, s)
        print("  [ok] struct net: 加 net_cookie")
    else:
        MISS.append("net:struct")


# ─────────────────────────────────────────────────────────────
# F. icsk_delack_max / icsk_rto_min
# ─────────────────────────────────────────────────────────────
def _secF():
    print("[F] inet_connection_sock 字段")
    IS = "include/net/inet_connection_sock.h"
    s = rd(IS)
    if s is None:
        print("  [--] 无 inet_connection_sock.h")
        return
    added = []
    if "icsk_delack_max" not in s:
        anchor = "\t__u32\t\t\ticsk_delack_min;"
        if anchor in s:
            s = s.replace(anchor, anchor + "\n\t__u32\t\t\ticsk_delack_max;\t/* kernel-bpf (5.x) */", 1)
            added.append("delack_max")
    if "icsk_rto_min" not in s:
        anchor = "\t__u32\t\t\ticsk_rto;"
        if anchor in s:
            s = s.replace(anchor, anchor + "\n\t__u32\t\t\ticsk_rto_min;\t/* kernel-bpf (5.x) */", 1)
            added.append("rto_min")
    if added:
        wr(IS, s)
        print("  [ok] inet_connection_sock.h: 加 %s" % ",".join(added))
    else:
        print("  [--] 字段已存在或锚点不同")


# ─────────────────────────────────────────────────────────────
# G. saved_syn / sk_skb_cb 等结构体前向声明
# ─────────────────────────────────────────────────────────────
def _secG():
    print("[G] 结构体与零散")
    BH = "include/linux/bpf.h"
    h = rd(BH)
    if h:
        need = []
        for name in ["bpf_fib_lookup", "saved_syn", "sk_skb_cb",
                     "xdp_rxq_info", "xdp_txq_info"]:
            if "struct %s;" % name not in h and "struct %s {" % name not in h:
                need.append(name)
        if need:
            decl = "".join("struct %s;\n" % n for n in need)
            m = re.search(r"(#include <uapi/linux/bpf.h>\n)", h)
            if m:
                h = h[:m.end()] + "\n/* kernel-bpf backport forward decls */\n" + decl + h[m.end():]
                wr(BH, h)
                print("  [ok] bpf.h: 前向声明 %s" % ",".join(need))

    # G2. ip_tunnel_info_opts_set 参数
    TN = "include/net/ip_tunnels.h"
    t = rd(TN)
    if t and "ip_tunnel_info_opts_set(struct ip_tunnel_info *info,\n\t\t\t     const void *from, int len)" in t:
        print("  [--] ip_tunnel_info_opts_set 锚点已变，跳过")
    # G3. skb_set_tunnel_key 的 3 参版本
    # （如果补丁用了 4 参，这里补一个包装）


SECTIONS = [
    ("A-static_assert", _secA),
    ("B-filter_xdp", _secB),
    ("C-peer_dev", _secC),
    ("D-neigh", _secD),
    ("E-net_cookie", _secE),
    ("F-icsk", _secF),
    ("G-misc", _secG),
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
print("ci_fixes4: 完成")
