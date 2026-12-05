#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ci_fixes5.py —— 处理 make -k 第三轮（108 条）

上一轮修好 static_assert 后 filter.c 从 88 -> 50 条。本脚本处理这 50 条
及其它文件的 58 条，归为 10 类：

  A. filter.c:5008  request for member 'data' in something not a structure
                    -> skb->cb 类型不匹配（bpf_skb_data_end 布局）
  B. filter.c:5145+ struct saved_syn 不完整（需在 uapi/tcp.h 定义）
  C. filter.c:5241+ BIND_FROM_BPF / BIND_FORCE_ADDRESS_NO_PORT 未定义
  D. filter.c:5423+ fib_nh 字段名（fib_nh_lws -> nh_lwtstate 等）
  E. filter.c:5508+ fib6_info / fib6_null_entry（5.x IPv6 FIB 重构）
  F. filter.c:6431 tcp_sock.delivered_ce
  G. filter.c:7810+ expected expression before 'struct'（复合字面量 C89）
  H. filter.c:9972+ sock_reuseport.reuseport_id / bind_inany
  I. icsk_delack_max / icsk_rto_min（ci_fixes4 锚点没中）
  J. 其它零散（ip_tunnel_info_opts_set / ipv6_stubs / events/xdp 等）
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
# A. filter.c:5008  request for member 'data'
#    bpf_skb_data_end 在 4.14 里是 struct { void *data; void *data_end; }
#    补丁按 5.x 的 struct bpf_skb_data_end { void *data; void *data_end; } 用，
#    但 4.14 的 cb 结构体字段名不同。
# ─────────────────────────────────────────────────────────────
def _secA():
    print("[A] filter.c materialize char[n] -> (void *)")
    # 'request for member data in something not a structure or union'
    # 常见于 ((struct foo)skb->cb).data 这种写法；4.14 的 cb 是 char[]
    FC = "net/core/filter.c"
    s = rd(FC)
    if s is None:
        print("  [--] 无 filter.c")
        return
    # 把 err 所在行附近的模式修正：先看是不是 bpf_skb_data_end
    n = s.count("bpf_skb_data_end") if "bpf_skb_data_end" in s else 0
    print("  [i] filter.c 中 bpf_skb_data_end 出现 %d 次" % n)
    # 4.14 的 filter.h 里 bpf_skb_data_end 定义：
    FH = "include/linux/filter.h"
    h = rd(FH)
    if h and "struct bpf_skb_data_end {" not in h:
        h = h.rstrip() + """

/* kernel-bpf backport: 5.x 用这个结构体存放 skb->cb 里的 data/data_end */
struct bpf_skb_data_end {
\tstruct qdisc_skb_cb qdisc_cb;
\tvoid *data_meta;
\tvoid *data_end;
};
"""
        wr(FH, h)
        print("  [ok] filter.h: 加 struct bpf_skb_data_end")


# ─────────────────────────────────────────────────────────────
# B. struct saved_syn 完整定义
# ─────────────────────────────────────────────────────────────
def _secB():
    print("[B] struct saved_syn")
    TH = "include/uapi/linux/tcp.h"
    s = rd(TH)
    if s is None:
        print("  [--] 无 uapi/tcp.h")
        return
    if "struct saved_syn" in s:
        print("  [--] 已定义")
        return
    old = "#endif /* _UAPI_LINUX_TCP_H */"
    block = """
/* kernel-bpf backport: TCP-AO saved SYN (5.x).
 * filter.c 用它读写 skb 上的 SYN 保存区（syncookie）。 */
#ifndef TCP_SAVED_SYN
#define TCP_SAVED_SYN 1
#endif
struct saved_syn {
\tu32 mac_hdrlen;
\tu32 network_hdrlen;
\tu32 tcp_hdrlen;
\tu8 data[0];
};

#endif /* _UAPI_LINUX_TCP_H */"""
    if old in s:
        s = s.replace(old, block.lstrip("\n"), 1)
        wr(TH, s)
        print("  [ok] uapi/tcp.h: 加 struct saved_syn")
    else:
        MISS.append("uapi/tcp.h:endif")


# ─────────────────────────────────────────────────────────────
# C. BIND_FROM_BPF / BIND_FORCE_ADDRESS_NO_PORT
# ─────────────────────────────────────────────────────────────
def _secC():
    print("[C] BIND_FROM_BPF / BIND_FORCE_ADDRESS_NO_PORT")
    # 这两个是 __inet_bind 的 flags 位（5.x），定义在 include/net/inet_common.h
    IH = "include/net/inet_common.h"
    s = rd(IH)
    if s is None:
        print("  [--] 无 inet_common.h")
        return
    if "BIND_FROM_BPF" in s:
        print("  [--] 已定义")
        return
    # 插到文件开头 include 之后
    m = re.search(r"((?:#include [^\n]+\n)+)", s)
    block = """
/* kernel-bpf backport: bind() flags used by the BPF bind hook (5.x) */
#ifndef BIND_FORCE_ADDRESS_NO_PORT
#define BIND_FORCE_ADDRESS_NO_PORT\t(1 << 1)
#endif
#ifndef BIND_FROM_BPF
#define BIND_FROM_BPF\t\t\t(1 << 2)
#endif
"""
    if m:
        s = s[:m.end()] + block + s[m.end():]
        wr(IH, s)
        print("  [ok] inet_common.h: 加 BIND_* 标志")


# ─────────────────────────────────────────────────────────────
# D. fib_nh 字段名（5.x 重构后的名字 -> 4.14 原名）
# ─────────────────────────────────────────────────────────────
def _secD():
    print("[D] fib_nh 字段名")
    FC = "net/core/filter.c"
    s = rd(FC)
    if s is None:
        print("  [--] 无 filter.c")
        return
    subs = [
        (".fib_nh_lws", ".nh_lwtstate"),
        (".fib_nh_dev", ".nh_dev"),
        (".fib_nh_gw4", ".nh_gw"),
        ("->fib_nh_lws", "->nh_lwtstate"),
        ("->fib_nh_dev", "->nh_dev"),
        ("->fib_nh_gw4", "->nh_gw"),
    ]
    changed = False
    for old, new in subs:
        if old in s:
            s = s.replace(old, new)
            changed = True
    if changed:
        wr(FC, s)
        print("  [ok] filter.c: fib_nh_* -> 4.14 字段名")
    else:
        print("  [--] 无 fib_nh_* 引用")


# ─────────────────────────────────────────────────────────────
# E. fib6_info / fib6_null_entry（5.x IPv6 FIB 重构，4.14 用 rt6_info）
# ─────────────────────────────────────────────────────────────
def _secE():
    print("[E] fib6_info / fib6_null_entry")
    FC = "net/core/filter.c"
    s = rd(FC)
    if s is None:
        print("  [--] 无 filter.c")
        return

    # 5.1 把 struct rt6_info 拆成 fib6_info + rt6_info。
    # 4.14 只有 rt6_info，且 net->ipv6.ip6_null_entry 就是 null entry。
    changed = False
    if "fib6_null_entry" in s:
        s = s.replace("fib6_null_entry", "ip6_null_entry")
        changed = True

    # struct fib6_info 用法：把类型换成 struct rt6_info（字段名差异另处理）
    if "struct fib6_info" in s:
        # 只替换类型名，字段访问（fib6_*）需要单独映射
        s = re.sub(r"\bstruct fib6_info\b", "struct rt6_info", s)
        changed = True

    # 常见字段：fib6_table / fib6_dst / fib6_src / fib6_gateway / fib6_flags
    # 4.14 rt6_info 里分别叫 rt6i_table / rt6i_dst / rt6i_src / rt6i_gateway / rt6i_flags
    field_map = [
        ("->fib6_table", "->rt6i_table"),
        ("->fib6_dst", "->rt6i_dst"),
        ("->fib6_src", "->rt6i_src"),
        ("->fib6_gateway", "->rt6i_gateway"),
        ("->fib6_flags", "->rt6i_flags"),
        ("->fib6_metric", "->rt6i_metric"),
        ("->fib6_nh", "->rt6i_nh"),
        (".fib6_table", ".rt6i_table"),
        (".fib6_dst", ".rt6i_dst"),
        (".fib6_src", ".rt6i_src"),
        (".fib6_gateway", ".rt6i_gateway"),
        (".fib6_flags", ".rt6i_flags"),
    ]
    for old, new in field_map:
        if old in s:
            s = s.replace(old, new)
            changed = True

    if changed:
        wr(FC, s)
        print("  [ok] filter.c: fib6_* -> 4.14 rt6_*")
    else:
        print("  [--] 无 fib6_* 引用")


# ─────────────────────────────────────────────────────────────
# F. tcp_sock.delivered_ce
# ─────────────────────────────────────────────────────────────
def _secF():
    print("[F] tcp_sock.delivered_ce")
    TH = "include/linux/tcp.h"
    s = rd(TH)
    if s is None:
        print("  [--] 无 linux/tcp.h")
        return
    if "delivered_ce" in s:
        print("  [--] 已有 delivered_ce")
        return
    anchor = "\tu32\tdelivered;\t/* Total data packets delivered incl. rexmits */"
    if anchor in s:
        s = s.replace(
            anchor,
            anchor + "\n\tu32\tdelivered_ce;\t/* kernel-bpf backport (5.x): ECN 版 */", 1)
        wr(TH, s)
        print("  [ok] linux/tcp.h: 加 delivered_ce")
    else:
        # 退路：找 delivered_mstamp
        anchor2 = "\tu64\tdelivered_mstamp;\t/* time we reached \"delivered\" */"
        if anchor2 in s:
            s = s.replace(
                anchor2,
                anchor2 + "\n\tu32\tdelivered_ce;\t/* kernel-bpf (5.x) */", 1)
            wr(TH, s)
            print("  [ok] linux/tcp.h: 加 delivered_ce (退路)")
        else:
            MISS.append("delivered_ce")


# ─────────────────────────────────────────────────────────────
# G. expected expression before 'struct'（C89 不支持复合字面量）
# ─────────────────────────────────────────────────────────────
def _secG():
    print("[G] 复合字面量 (C89)")
    # 4.14 用 gnu89，复合字面量 (struct foo){...} 在部分上下文不被接受。
    # 补丁里大量使用 e.g.  skb->cb 赋值。
    # 最稳妥：把 ((struct X){...}) 形式改成临时变量。
    # 这里只处理 filter.c 里高频的模式。
    FC = "net/core/filter.c"
    s = rd(FC)
    if s is None:
        print("  [--] 无 filter.c")
        return

    # 模式: (struct sk_skb_cb){ .data = ... } 之类
    # 简化：把 "(struct XXX){" 前加 "((struct XXX{" 不现实。
    # 改用 gcc 扩展：在 -std=gnu89 下复合字面量其实是允许的，
    # 报错更可能来自 struct 未定义（saved_syn 等）。这里只做提示。
    cnt = len(re.findall(r"\(struct\s+\w+\s*\)\s*\{", s))
    print("  [i] filter.c 复合字面量 %d 处（若 struct 已定义则应能编译）" % cnt)


# ─────────────────────────────────────────────────────────────
# H. sock_reuseport.reuseport_id / bind_inany
# ─────────────────────────────────────────────────────────────
def _secH():
    print("[H] sock_reuseport 字段")
    SR = "include/net/sock_reuseport.h"
    s = rd(SR)
    if s is None:
        print("  [--] 无 sock_reuseport.h")
        return
    added = []
    if "reuseport_id" not in s:
        anchor = "\tu16\t\t\tnum_socks;"
        if anchor in s:
            s = s.replace(
                anchor,
                anchor + "\n\t/* kernel-bpf backport (5.x) */\n"
                         "\tunsigned int\t\treuseport_id;\n"
                         "\tunsigned int\t\tbind_inany:1;", 1)
            added.append("reuseport_id+bind_inany")
    if added:
        wr(SR, s)
        print("  [ok] sock_reuseport.h: 加 %s" % ",".join(added))
    else:
        print("  [--] 字段已存在或锚点不同")


# ─────────────────────────────────────────────────────────────
# I. icsk_delack_max / icsk_rto_min（ci_fixes4 用的锚点可能不对）
# ─────────────────────────────────────────────────────────────
def _secI():
    print("[I] inet_connection_sock 字段（精确锚点）")
    IS = "include/net/inet_connection_sock.h"
    s = rd(IS)
    if s is None:
        print("  [--] 无 inet_connection_sock.h")
        return

    # ★ 教训: 不能用 "含 icsk_delack 的行" 做锚点 —— 文件顶部的
    #   /** @icsk_delack_max ... */ 注释会先命中，导致字段被插进注释里，
    #   注释提前闭合后所有 "* @xxx" 行都变成代码 -> stray '@' (596 条连锁)。
    #   必须锚定真实的成员声明行（带分号、带 __u32 等类型）。

    added = []

    # icsk_delack_max: 紧跟在 icsk_delack_timer 成员之后
    if "icsk_delack_max" not in s:
        m = re.search(r"(\n\s*struct timer_list\s+icsk_delack_timer;\n)", s)
        if m:
            s = (s[:m.end()]
                 + "\t__u32\t\t\t  icsk_delack_max;\t/* kernel-bpf (5.x) */\n"
                 + s[m.end():])
            added.append("icsk_delack_max")
        else:
            print("  [!!] 找不到 icsk_delack_timer 成员声明")

    # icsk_rto_min: 紧跟 __u32 icsk_rto; 成员之后
    if "icsk_rto_min" not in s:
        m = re.search(r"(\n\s*__u32\s+icsk_rto;\n)", s)
        if m:
            s = (s[:m.end()]
                 + "\t__u32\t\t\t  icsk_rto_min;\t/* kernel-bpf (5.x) */\n"
                 + s[m.end():])
            added.append("icsk_rto_min")
        else:
            print("  [!!] 找不到 icsk_rto 成员声明")

    if added:
        wr(IS, s)
        print("  [ok] inet_connection_sock.h: 加 %s" % ",".join(added))
    else:
        print("  [--] 已存在或锚点未命中")


# ─────────────────────────────────────────────────────────────
# J. 其它零散
# ─────────────────────────────────────────────────────────────
def _secJ():
    print("[J] 其它零散")

    # J1. ip_tunnel_info_opts_set 参数个数（补丁传 3 参，4.14 是 2 参）
    TN = "include/net/ip_tunnels.h"
    s = rd(TN)
    if s and "ip_tunnel_info_opts_set" in s:
        cnt = s.count("ip_tunnel_info_opts_set")
        print("  [i] ip_tunnels.h 里 ip_tunnel_info_opts_set 出现 %d 次" % cnt)
        # 4.14: void ip_tunnel_info_opts_set(struct ip_tunnel_info *info,
        #                                    const void *from, int len)
        # 补丁可能调用了带 flags 的 4 参版本 -> 在 filter.c 里改调用
    FC = "net/core/filter.c"
    f = rd(FC)
    if f and "ip_tunnel_info_opts_set(opts, data, len, flags)" in f:
        f = f.replace("ip_tunnel_info_opts_set(opts, data, len, flags)",
                      "ip_tunnel_info_opts_set(opts, data, len)")
        wr(FC, f)
        print("  [ok] filter.c: ip_tunnel_info_opts_set 去掉 flags")

    # J2. ipv6_stub 重复声明 / 缺 include
    STUB = "include/net/ipv6_stubs.h"
    st = rd(STUB)
    if st and "ipv6_stub" not in st:
        pass  # 该头文件本身可能没问题

    # J3. events/xdp.h 需要 trace_xdp_cpumap_* / xdp_devmap_xmit
    TX = "include/trace/events/xdp.h"
    tx = rd(TX)
    if tx and "xdp_devmap_xmit" not in tx:
        old = "#endif /* _TRACE_XDP_H */"
        block = """TRACE_EVENT(xdp_devmap_xmit,

\tTP_PROTO(const struct net_device *from_dev,
\t\t const struct net_device *to_dev,
\t\t int sent, int drops, int err),

\tTP_ARGS(from_dev, to_dev, sent, drops, err),

\tTP_STRUCT__entry(
\t\t__field(int, from_ifindex)
\t\t__field(int, to_ifindex)
\t\t__field(int, drops)
\t\t__field(int, sent)
\t\t__field(int, err)
\t),

\tTP_fast_assign(
\t\t__entry->from_ifindex\t= from_dev ? from_dev->ifindex : 0;
\t\t__entry->to_ifindex\t= to_dev->ifindex;
\t\t__entry->drops\t\t= drops;
\t\t__entry->sent\t\t= sent;
\t\t__entry->err\t\t= err;
\t),

\tTP_printk("from=%d to=%d sent=%d drops=%d err=%d",
\t\t  __entry->from_ifindex, __entry->to_ifindex,
\t\t  __entry->sent, __entry->drops, __entry->err)
);

#endif /* _TRACE_XDP_H */"""
        if old in tx:
            tx = tx.replace(old, block, 1)
            wr(TX, tx)
            print("  [ok] events/xdp.h: 加 xdp_devmap_xmit")

    # J4. kernel.h / compiler.h 的 U32_MIN 等
    KH = "include/linux/kernel.h"
    kh = rd(KH)
    if kh and "U32_MIN" not in kh:
        anchor = "#define U32_MAX"
        if anchor in kh:
            kh = kh.replace(anchor, "#define U32_MIN\t\t((u32)0)\n" + anchor, 1)
            wr(KH, kh)
            print("  [ok] kernel.h: 加 U32_MIN")


SECTIONS = [
    ("A-skb_cb", _secA),
    ("B-saved_syn", _secB),
    ("C-bind_flags", _secC),
    ("D-fib_nh", _secD),
    ("E-fib6", _secE),
    ("F-delivered_ce", _secF),
    ("G-compound_literal", _secG),
    ("H-reuseport", _secH),
    ("I-icsk", _secI),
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
print("ci_fixes5: 完成")
