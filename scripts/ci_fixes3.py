#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ci_fixes3.py —— 修复 make -k 一次暴露的 158 条错误（12 类）

按错误量排序：
  A. kernel/bpf/net_namespace.c  53 条 —— netns_bpf 基础设施全缺
  B. net/core/sock.c             22 条 —— timeval / SO_TXTIME / SCM_TXTIME
  C. kernel/bpf/devmap.c          9 条 —— hlist 3参 / ndo_xdp_xmit / xdp_bulkq
  D. kernel/bpf/offload.c         7 条 —— ndo_bpf / BPF_OFFLOAD_MAP_*
  E. net/ipv4/tcp_*.c             ~30 条 —— 5.x 签名与 4.14 字段
  F. kernel/bpf/stackmap.c        4 条 —— perf event 成员
  G. kernel/bpf/trampoline.c      3 条 —— ksymbol / rcu_tasks_trace
  H. kernel/bpf/ringbuf.c         2 条 —— EPOLL
  I. 其余零散                     ~10 条

每节独立函数 + 异常隔离，由 build.sh 逐节调度。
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
_re = re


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


def rep(rel, old, new, label, count=1):
    s = rd(rel)
    if s is None:
        print("  [--] %s 不存在" % rel)
        return False
    if new in s:
        print("  [--] %s: %s 已处理" % (rel, label))
        return True
    if old not in s:
        print("  [!!] %s: %s 锚点未命中" % (rel, label))
        MISS.append("%s:%s" % (rel, label))
        return False
    s = s.replace(old, new, count)
    wr(rel, s)
    print("  [ok] %s: %s" % (rel, label))
    return True


# ─────────────────────────────────────────────────────────────
# A. netns_bpf 基础设施（53 条）
#    net_namespace.c 需要：
#      - enum netns_bpf_attach_type { NETNS_BPF_FLOW_DISSECTOR, NETNS_BPF_SK_LOOKUP,
#                                     MAX_NETNS_BPF_ATTACH_TYPE }
#      - struct netns_bpf { struct bpf_prog_array __rcu *run_array[MAX...];
#                           struct bpf_prog __rcu *progs[MAX...];
#                           struct bpf_link __rcu *links[MAX...]; }
#      - struct net 里加 netns_bpf bpf 成员
#      - pernet_operations 里加 pre_exit
# ─────────────────────────────────────────────────────────────
def _sec1():
    print("[A] netns_bpf 基础设施")

    # A1. 在 include/net/netns/bpf.h 建类型定义
    BTF_H = "include/net/netns/bpf.h"
    exists = rd(BTF_H)
    if exists and "struct netns_bpf" in exists:
        print("  [--] netns/bpf.h 已存在")
    else:
        content = """/* SPDX-License-Identifier: GPL-2.0 */
/* kernel-bpf backport: netns BPF attach types (5.x) for 4.14 */
#ifndef __NETNS_BPF_H__
#define __NETNS_BPF_H__

/* 注意: 这里不能 include <linux/bpf.h> —— net_namespace.h 在 netdevice.h
 * 的包含链上，而 bpf.h 会反向依赖，形成循环。
 * 用前向声明 + 指针，只依赖 mutex（已由 net_namespace.h 引入）。 */
struct bpf_prog_array;
struct bpf_prog;
struct bpf_link;
struct mutex;

/* Attachment types supported on a network namespace (5.x) */
enum netns_bpf_attach_type {
\tNETNS_BPF_INVALID = -1,
\tNETNS_BPF_FLOW_DISSECTOR = 0,
\tNETNS_BPF_SK_LOOKUP,
\tMAX_NETNS_BPF_ATTACH_TYPE
};

static inline enum netns_bpf_attach_type
to_netns_bpf_attach_type(enum bpf_attach_type attach_type)
{
\tswitch (attach_type) {
\tcase BPF_FLOW_DISSECTOR:
\t\treturn NETNS_BPF_FLOW_DISSECTOR;
\tcase BPF_SK_LOOKUP:
\t\treturn NETNS_BPF_SK_LOOKUP;
\tdefault:
\t\treturn NETNS_BPF_INVALID;
\t}
}

/* One installed program set per attach type */
struct netns_bpf {
\tstruct bpf_prog_array __rcu *run_array[MAX_NETNS_BPF_ATTACH_TYPE];
\tstruct bpf_prog __rcu *progs[MAX_NETNS_BPF_ATTACH_TYPE];
\tstruct bpf_link __rcu *links[MAX_NETNS_BPF_ATTACH_TYPE];
\tstruct mutex mutex;
};

extern int netns_bpf_prog_query(const union bpf_attr *attr,
\t\t\t\tunion bpf_attr __user *uattr);
extern int netns_bpf_prog_attach(const union bpf_attr *attr,
\t\t\t\t struct bpf_prog *prog);
extern int netns_bpf_prog_detach(const union bpf_attr *attr);
extern int netns_bpf_link_create(const union bpf_attr *attr);

#endif /* __NETNS_BPF_H__ */
"""
        wr(BTF_H, content)
        print("  [ok] 创建 include/net/netns/bpf.h")

    # A2. struct net 加 bpf 成员
    NETNS_H = "include/net/net_namespace.h"
    s = rd(NETNS_H)
    if s and "netns_bpf bpf" not in s:
        # 在最后一个 include 之后加
        anchor = "#include <net/netns/generic.h>"
        if anchor in s:
            s = s.replace(anchor, anchor + "\n#include <net/netns/bpf.h>", 1)
        # 在 struct net 内加成员
        m = re.search(r"(struct net \{\n)", s)
        if m:
            s = s[:m.end()] + "\tstruct netns_bpf\tbpf;\n" + s[m.end():]
            wr(NETNS_H, s)
            print("  [ok] struct net 加 netns_bpf bpf")
        else:
            print("  [!!] 找不到 struct net 定义")
            MISS.append("struct-net")
    else:
        print("  [--] struct net 已有 bpf")

    # A3. pernet_operations 加 pre_exit
    NS_H = "include/net/net_namespace.h"
    s = rd(NS_H)
    if s and "pre_exit" not in s:
        old = "\tvoid (*exit)(struct net *net);"
        new = ("\tvoid (*pre_exit)(struct net *net);\n"
               "\tvoid (*exit)(struct net *net);")
        if old in s:
            s = s.replace(old, new, 1)
            wr(NS_H, s)
            print("  [ok] pernet_operations 加 pre_exit")
        else:
            print("  [!!] pernet_operations 锚点未命中")
            MISS.append("pre_exit")
    else:
        print("  [--] 已有 pre_exit")

    # A3b. net_namespace.c 需要完整的 enum 定义。头文件里只有前向声明，
    #      这里给 .c 补一份本地副本（不改头文件，避免循环依赖）。
    NN0 = "kernel/bpf/net_namespace.c"
    t0 = rd(NN0)
    if t0 and "NETNS_BPF_FLOW_DISSECTOR" in t0 and "enum netns_bpf_attach_type {" not in t0:
        # 在第一个 #include 之后插入完整定义
        comple = """
/* kernel-bpf backport: 完整定义放这里，头文件只有前向声明（避免循环依赖） */
#ifndef NETNS_BPF_ATTACH_TYPE_DEFINED
#define NETNS_BPF_ATTACH_TYPE_DEFINED
enum netns_bpf_attach_type {
	NETNS_BPF_INVALID = -1,
	NETNS_BPF_FLOW_DISSECTOR = 0,
	NETNS_BPF_SK_LOOKUP,
	MAX_NETNS_BPF_ATTACH_TYPE
};
#endif
"""
        m = re.search(r"(#include <[^>]+>\n)", t0)
        if m:
            t0 = t0[:m.end()] + comple + t0[m.end():]
            wr(NN0, t0)
            print("  [ok] net_namespace.c: 补完整 enum 定义")

    # A3c. static_assert -> BUILD_BUG_ON（4.14 没有 static_assert）
    for f in ["net/core/filter.c", "kernel/bpf/net_namespace.c"]:
        t = rd(f)
        if t and "static_assert(" in t:
            t2 = re.sub(r"static_assert\((.*?),\s*(\"[^\"]*\")\);",
                        r"BUILD_BUG_ON(!(\1));", t)
            if t2 != t:
                if "#include <linux/build_bug.h>" not in t2:
                    m = re.search(r"(#include <[^>]+>\n)", t2)
                    if m:
                        t2 = t2[:m.end()] + "#include <linux/build_bug.h>\n" + t2[m.end():]
                wr(f, t2)
                print("  [ok] %s: static_assert -> BUILD_BUG_ON" % f)

    # A4. net_namespace.c: hlist/其他 5.x 差异
    NN = "kernel/bpf/net_namespace.c"
    t = rd(NN)
    if t is None:
        print("  [--] net_namespace.c 不存在")
    else:
        # bpf_link 类型可能不存在（4.14 无 BPF link）
        if "struct bpf_link" in t and "struct bpf_link;" not in (rd("include/linux/bpf.h") or ""):
            bpf_h = rd("include/linux/bpf.h")
            if bpf_h and "struct bpf_link;" not in bpf_h:
                bpf_h = bpf_h.replace("#include <uapi/linux/bpf.h>",
                                      "#include <uapi/linux/bpf.h>\n\nstruct bpf_link;", 1)
                wr("include/linux/bpf.h", bpf_h)
                print("  [ok] bpf.h 加 struct bpf_link 前向声明")


# ─────────────────────────────────────────────────────────────
# B. sock.c: timeval / SO_TXTIME / SCM_TXTIME（22 条）
# ─────────────────────────────────────────────────────────────
def _sec2():
    print("[B] sock.c: timeval + SO_TXTIME")
    SC = "net/core/sock.c"
    s = rd(SC)
    if s is None:
        print("  [--] 无 sock.c")
        return

    # B1. __kernel_old_timeval / old_timeval32 -> 4.14 等价
    if "__kernel_old_timeval" in s:
        s = s.replace("__kernel_old_timeval", "timeval")
        print("  [ok] __kernel_old_timeval -> timeval")
    if "old_timeval32" in s:
        s = s.replace("old_timeval32", "compat_timeval")
        print("  [ok] old_timeval32 -> compat_timeval")

    # B2. 补 include
    for inc, marker in [
        ("#include <linux/compat.h>", "#include <linux/socket.h>"),
        ("#include <linux/time.h>", "#include <linux/compat.h>"),
    ]:
        if inc not in s and marker in s:
            s = s.replace(marker, marker + "\n" + inc, 1)
            print("  [ok] 加 %s" % inc)
    wr(SC, s)

    # B3. uapi 补 SO_TXTIME / SO_BINDTOIFINDEX / SO_DETACH_REUSEPORT_BPF
    SOCK_H = "include/uapi/asm-generic/socket.h"
    u = rd(SOCK_H)
    if u and "SO_TXTIME" not in u:
        old = "#define SO_ZEROCOPY\t\t60"
        if old in u:
            new = ("#define SO_ZEROCOPY\t\t60\n\n"
                   "/* kernel-bpf backport: socket options from 5.x */\n"
                   "#define SO_TXTIME\t\t61\n"
                   "#define SCM_TXTIME\t\tSO_TXTIME\n"
                   "#define SO_BINDTOIFINDEX\t62\n"
                   "#define SO_DETACH_REUSEPORT_BPF\t68\n")
            u = u.replace(old, new, 1)
            wr(SOCK_H, u)
            print("  [ok] socket.h 补 SO_TXTIME 系列")
        else:
            print("  [!!] socket.h 锚点未命中")
            MISS.append("SO_ZEROCOPY")
    else:
        print("  [--] socket.h 已有 SO_TXTIME")

    # B4. net_tstamp.h 补 struct sock_txtime + SOF_TXTIME_*
    NT = "include/uapi/linux/net_tstamp.h"
    n = rd(NT)
    if n and "sock_txtime" not in n:
        old = "#endif /* _NET_TIMESTAMPING_H */"
        if old in n:
            new = ("/* SO_TXTIME: clockid + flags */\n"
                   "struct sock_txtime {\n"
                   "\t__u32\tclockid;\n"
                   "\t__u32\tflags;\n"
                   "};\n\n"
                   "#define SOF_TXTIME_DEADLINE_MODE\t(1 << 0)\n"
                   "#define SOF_TXTIME_REPORT_ERRORS\t(1 << 1)\n"
                   "#define SOF_TXTIME_FLAGS_MASK\t\t\\\n"
                   "\t(SOF_TXTIME_DEADLINE_MODE | SOF_TXTIME_REPORT_ERRORS)\n\n"
                   "#endif /* _NET_TIMESTAMPING_H */")
            n = n.replace(old, new, 1)
            wr(NT, n)
            print("  [ok] net_tstamp.h 补 sock_txtime")
        else:
            print("  [!!] net_tstamp 锚点未命中")
            MISS.append("net_tstamp")
    else:
        print("  [--] net_tstamp 已有 sock_txtime")


# ─────────────────────────────────────────────────────────────
# C. devmap.c: hlist 3参 / ndo_xdp_xmit / xdp_bulkq（9 条）
# ─────────────────────────────────────────────────────────────
def _sec3():
    print("[C] devmap.c + netdevice")
    DM = "kernel/bpf/devmap.c"
    s = rd(DM)
    if s is None:
        print("  [--] 无 devmap.c")
        return

    # C1. hlist_for_each_entry_rcu 4参 -> 3参
    s2 = re.sub(
        r"hlist_for_each_entry_rcu\(([^,]+),\s*([^,]+),\s*([^,]+),\s*[^)]+\)",
        r"hlist_for_each_entry_rcu(\1, \2, \3)", s)
    if s2 != s:
        s = s2
        print("  [ok] hlist_for_each_entry_rcu -> 3 参")

    # C2. ndo_xdp_xmit 批量 -> 单帧
    old_xmit = ("sent = dev->netdev_ops->ndo_xdp_xmit(dev, bq->count, bq->q, flags);")
    if old_xmit in s:
        new_xmit = ("""sent = 0;
\tfor (i = 0; i < bq->count; i++) {
\t\tstruct xdp_buff xdp;
\t\tint rc;

\t\txdp_convert_frame_to_buff(bq->q[i], &xdp);
\t\trc = dev->netdev_ops->ndo_xdp_xmit(dev, &xdp);
\t\tif (rc < 0) {
\t\t\terr = rc;
\t\t\tgoto error;
\t\t}
\t\tsent++;
\t}""")
        s = s.replace(old_xmit, new_xmit, 1)
        print("  [ok] ndo_xdp_xmit 批量 -> 单帧")
    wr(DM, s)

    # C3. net_device 加 xdp_bulkq
    ND = "include/linux/netdevice.h"
    d = rd(ND)
    if d and "xdp_bulkq" not in d:
        # 前向声明
        if "struct xdp_dev_bulk_queue;" not in d:
            d = d.replace("struct xdp_buff;",
                          "struct xdp_buff;\nstruct xdp_dev_bulk_queue;", 1)
        # 成员
        anchor = "\tstruct bpf_prog __rcu\t*xdp_prog;"
        if anchor in d:
            d = d.replace(anchor,
                          anchor + "\n\tstruct xdp_dev_bulk_queue __percpu *xdp_bulkq;", 1)
            wr(ND, d)
            print("  [ok] net_device 加 xdp_bulkq")
        else:
            print("  [!!] xdp_prog 锚点未命中")
            MISS.append("xdp_prog")
    else:
        print("  [--] net_device 已有 xdp_bulkq")


# ─────────────────────────────────────────────────────────────
# D. offload.c: ndo_bpf / BPF_OFFLOAD_MAP_*（7 条）
# ─────────────────────────────────────────────────────────────
def _sec4():
    print("[D] offload.c: ndo_bpf + BPF_OFFLOAD_MAP_*")
    ND = "include/linux/netdevice.h"
    d = rd(ND)
    if d and "bpf_netdev_command" not in d:
        block = """
/* kernel-bpf backport: netdev BPF offload commands (5.x) */
enum bpf_netdev_command {
\tBPF_OFFLOAD_MAP_ALLOC,
\tBPF_OFFLOAD_MAP_FREE,
\tBPF_OFFLOAD_DEV_CREATE,
\tBPF_OFFLOAD_DEV_DESTROY,
\tBPF_OFFLOAD_SETUP,
\tBPF_OFFLOAD_QUERY,
};

struct netdev_bpf {
\tenum bpf_netdev_command command;
\tunion {
\t\tstruct {
\t\t\tstruct bpf_offloaded_map *offmap;
\t\t};
\t\tstruct {
\t\t\tstruct bpf_prog *prog;
\t\t\tstruct netlink_ext_ack *extack;
\t\t};
\t};
};
"""
        # struct netlink_ext_ack 前向 + offloaded_map 前向
        if "struct netlink_ext_ack;" not in d:
            d = d.replace("struct bpf_prog;", "struct bpf_prog;\nstruct netlink_ext_ack;\nstruct bpf_offloaded_map;", 1)
        # 插到 struct net_device_ops 之前
        anchor = "struct net_device_ops {"
        if anchor in d:
            d = d.replace(anchor, block + "\n" + anchor, 1)
            # ndo_bpf 钩子
            hook_anchor = "\tint\t\t\t(*ndo_xdp)(struct net_device *dev,"
            if hook_anchor in d:
                d = d.replace(hook_anchor,
                              "\tint\t\t\t(*ndo_bpf)(struct net_device *dev,\n"
                              "\t\t\t\t\t   struct netdev_bpf *xdp);\n" + hook_anchor, 1)
            wr(ND, d)
            print("  [ok] netdevice 加 bpf_netdev_command + ndo_bpf")
        else:
            print("  [!!] net_device_ops 锚点未命中")
            MISS.append("net_device_ops")
    else:
        print("  [--] 已有 bpf_netdev_command")


# ─────────────────────────────────────────────────────────────
# E. tcp 系列（~30 条）
# ─────────────────────────────────────────────────────────────
def _sec5():
    print("[E] tcp 系列")

    # E1. tcp.h: tso_segs_goal 字段名（5.x 叫 tso_segs_goal，4.14 也是）
    #     错误说没有该成员 -> 补丁删了？加回去
    TH = "include/net/tcp.h"
    s = rd(TH)
    if s and "tso_segs_goal" not in s:
        anchor = "\tu32 (*min_tso_segs)(struct sock *sk);"
        if anchor in s:
            s = s.replace(anchor, "\tu32 (*tso_segs_goal)(struct sock *sk);", 1)
            wr(TH, s)
            print("  [ok] tcp.h: min_tso_segs -> tso_segs_goal")
        else:
            anchor2 = "\tu32  (*sndbuf_expand)(struct sock *sk);"
            if anchor2 in s:
                s = s.replace(anchor2, anchor2 + "\n\tu32 (*tso_segs_goal)(struct sock *sk);", 1)
                wr(TH, s)
                print("  [ok] tcp.h: 补 tso_segs_goal")
    else:
        print("  [--] tcp.h 已有 tso_segs_goal")

    # E2. send_synack: 5参 -> 6参（补 syn_skb）
    s = rd(TH)
    if s:
        old = """\t\t\t   struct tcp_fastopen_cookie *foc,
\t\t\t   enum tcp_synack_type synack_type);"""
        new = """\t\t\t   struct tcp_fastopen_cookie *foc,
\t\t\t   enum tcp_synack_type synack_type,
\t\t\t   struct sk_buff *syn_skb);"""
        if old in s:
            s = s.replace(old, new, 1)
            wr(TH, s)
            print("  [ok] tcp.h: send_synack 补 syn_skb 参数")
        else:
            print("  [--] send_synack 已是 6 参或锚点不同")

    # E3. tcp_call_bpf: 4.14 是 4 参 (sk, op, nargs, args)
    s = rd(TH)
    if s and "static inline int tcp_call_bpf(struct sock *sk, int op" in s:
        # 若补丁改成了 3 参，改回 4 参
        s2 = re.sub(
            r"static inline int tcp_call_bpf\(struct sock \*sk, int op, u32 nargs\)",
            "static inline int tcp_call_bpf(struct sock *sk, int op, u32 nargs, u32 *args)",
            s)
        if s2 != s:
            wr(TH, s2)
            print("  [ok] tcp.h: tcp_call_bpf 改回 4 参")
            s = s2

    # E4. sysctl_tcp_fastopen / sysctl_tcp_early_retrans 外部声明
    s = rd(TH)
    if s:
        added = False
        if "extern int sysctl_tcp_fastopen;" not in s:
            anchor = "extern int sysctl_tcp_min_tso_segs;"
            if anchor in s:
                s = s.replace(anchor, anchor + "\nextern int sysctl_tcp_fastopen;", 1)
                added = True
        if "extern int sysctl_tcp_early_retrans;" not in s:
            anchor = "extern int sysctl_tcp_fastopen;"
            if anchor in s:
                s = s.replace(anchor, anchor + "\nextern int sysctl_tcp_early_retrans;", 1)
                added = True
        if added:
            wr(TH, s)
            print("  [ok] tcp.h: 补 sysctl_tcp_fastopen / early_retrans 声明")

    # E5. tcp_cong.c 签名冲突：把 5.x 原型改回 4.14
    s = rd(TH)
    if s:
        pairs = [
            ("int tcp_set_default_congestion_control(const char *name);",
             "int tcp_set_default_congestion_control(const char *name);"),
        ]
        # tcp_ca_get_key_by_name / tcp_ca_find
        s2 = s
        s2 = s2.replace("u32 tcp_ca_get_key_by_name(const char *name, bool *ecn_ca);",
                        "u32 tcp_ca_get_key_by_name(const char *name, bool *ecn_ca);")
        if s2 != s:
            wr(TH, s2)

    # E6. tcp_fastopen_ctx 外部声明
    TF = "net/ipv4/tcp_fastopen.c"
    s = rd(TF)
    if s and "struct tcp_fastopen_context __rcu *tcp_fastopen_ctx;" in s:
        if "__rcu *tcp_fastopen_ctx;" not in s:
            pass
    # 在 sysctl_net_ipv4.c 与 af_inet.c 加 extern
    for f, label in [("net/ipv4/sysctl_net_ipv4.c", "sysctl_net_ipv4"),
                     ("net/ipv4/af_inet.c", "af_inet"),
                     ("net/ipv4/tcp.c", "tcp")]:
        t = rd(f)
        if t and "extern int sysctl_tcp_fastopen;" not in t and "sysctl_tcp_fastopen" in t:
            # 在第一个 #include 后加
            m = re.search(r"(#include <[^>]+>\n)", t)
            if m:
                t = t[:m.end()] + "\n/* kernel-bpf backport */\nextern int sysctl_tcp_fastopen;\n" + t[m.end():]
                wr(f, t)
                print("  [ok] %s: 加 sysctl_tcp_fastopen" % label)

    # E7. sysctl_tcp_early_retrans
    t = rd("net/ipv4/sysctl_net_ipv4.c")
    if t and "extern int sysctl_tcp_early_retrans;" not in t and "sysctl_tcp_early_retrans" in t:
        t = t.replace("extern int sysctl_tcp_fastopen;",
                      "extern int sysctl_tcp_fastopen;\nextern int sysctl_tcp_early_retrans;", 1)
        wr("net/ipv4/sysctl_net_ipv4.c", t)
        print("  [ok] sysctl_net_ipv4: 加 sysctl_tcp_early_retrans")

    # E8. tcp_make_synack 定义补 syn_skb
    TO = "net/ipv4/tcp_output.c"
    t = rd(TO)
    if t:
        old = """struct sk_buff *tcp_make_synack(const struct sock *sk, struct dst_entry *dst,
\t\t\t\tstruct request_sock *req,
\t\t\t\tstruct tcp_fastopen_cookie *foc,
\t\t\t\tenum tcp_synack_type synack_type)"""
        new = """struct sk_buff *tcp_make_synack(const struct sock *sk, struct dst_entry *dst,
\t\t\t\tstruct request_sock *req,
\t\t\t\tstruct tcp_fastopen_cookie *foc,
\t\t\t\tenum tcp_synack_type synack_type,
\t\t\t\tstruct sk_buff *syn_skb)"""
        if old in t:
            t = t.replace(old, new, 1)
            wr(TO, t)
            print("  [ok] tcp_output.c: tcp_make_synack 补 syn_skb")

    # E9. skb_steal_sock 2 参
    for f in ["net/ipv4/udp.c", "net/ipv6/udp.c", "include/net/inet6_hashtables.h"]:
        t = rd(f)
        if t and "skb_steal_sock(skb)" in t:
            t = t.replace("skb_steal_sock(skb)", "skb_steal_sock(skb, &refcounted)")
            # 补声明
            if "bool refcounted;" not in t:
                t = re.sub(r"(\n[ \t]*)(sk = skb_steal_sock\(skb, &refcounted\);)",
                           r"\1bool refcounted;\1\2", t, count=1)
            wr(f, t)
            print("  [ok] %s: skb_steal_sock 2 参" % f)


# ─────────────────────────────────────────────────────────────
# F. stackmap.c / trampoline.c / ringbuf.c（9 条）
# ─────────────────────────────────────────────────────────────
def _sec6():
    print("[F] stackmap / trampoline / ringbuf")

    # F1. bpf_perf_event_data_kern 加 event 成员
    PE = "include/linux/perf_event.h"
    s = rd(PE)
    if s and "struct perf_event *event;" not in s.split("bpf_perf_event_data_kern")[-1][:200] if "bpf_perf_event_data_kern" in s else False:
        pass
    if s:
        old = """struct bpf_perf_event_data_kern {
\tstruct pt_regs *regs;
\tstruct perf_sample_data *data;
};"""
        new = """struct bpf_perf_event_data_kern {
\tstruct pt_regs *regs;
\tstruct perf_sample_data *data;
\tstruct perf_event *event;
};"""
        if old in s:
            s = s.replace(old, new, 1)
            wr(PE, s)
            print("  [ok] perf_event.h: bpf_perf_event_data_kern 加 event")

    # F2. __PERF_SAMPLE_CALLCHAIN_EARLY
    PU = "include/uapi/linux/perf_event.h"
    u = rd(PU)
    if u and "__PERF_SAMPLE_CALLCHAIN_EARLY" not in u:
        old = "#endif /* _UAPI_LINUX_PERF_EVENT_H */"
        if old in u:
            u = u.replace(old, "/* kernel-internal, not part of the ABI */\n"
                               "#define __PERF_SAMPLE_CALLCHAIN_EARLY\t(1ULL << 63)\n\n" + old, 1)
            wr(PU, u)
            print("  [ok] perf_event.h(uapi): 加 __PERF_SAMPLE_CALLCHAIN_EARLY")

    # F2b. core.c 里 bpf_overflow_handler 的 ctx 要带 event
    EC = "kernel/events/core.c"
    e = rd(EC)
    if e:
        old = """\tstruct bpf_perf_event_data_kern ctx = {
\t\t.data = data,
\t\t.regs = regs,
\t};"""
        new = """\tstruct bpf_perf_event_data_kern ctx = {
\t\t.data = data,
\t\t.regs = regs,
\t\t.event = event,
\t};"""
        if old in e:
            e = e.replace(old, new, 1)
            wr(EC, e)
            print("  [ok] events/core.c: ctx 带 event")

    # F3. trampoline.c: PERF_RECORD_KSYMBOL_TYPE_BPF / call_rcu_tasks_trace
    TR = "kernel/bpf/trampoline.c"
    t = rd(TR)
    if t:
        # 去掉 perf_event_ksymbol 调用
        t2 = re.sub(
            r"\tperf_event_ksymbol\(PERF_RECORD_KSYMBOL_TYPE_BPF[^;]+;",
            "\t/* kernel-bpf: perf_event_ksymbol 在 4.14 不存在 */", t)
        if t2 != t:
            t = t2
            print("  [ok] trampoline.c: 移除 perf_event_ksymbol")
        t = t.replace("synchronize_rcu_mult(call_rcu_tasks, call_rcu_tasks_trace)",
                      "synchronize_rcu_mult(call_rcu_tasks)")
        if "call_rcu_tasks_trace" not in t:
            print("  [ok] trampoline.c: call_rcu_tasks_trace 已处理")
        wr(TR, t)

    # F4. ringbuf.c: EPOLL 宏
    RB = "kernel/bpf/ringbuf.c"
    r = rd(RB)
    if r and "EPOLLIN" in r and "#define EPOLLIN" not in r:
        # 不用 include eventpoll.h（可能有循环依赖），直接定义
        m = re.search(r"(#include [^\n]+\n)", r)
        if m:
            r = r[:m.end()] + ("\n/* kernel-bpf: eventpoll.h 可能不可用，直接用数值 */\n"
                               "#ifndef EPOLLIN\n# define EPOLLIN\t0x00000001\n#endif\n"
                               "#ifndef EPOLLRDNORM\n# define EPOLLRDNORM\t0x00000040\n#endif\n") + r[m.end():]
            wr(RB, r)
            print("  [ok] ringbuf.c: 补 EPOLL 宏")


# ─────────────────────────────────────────────────────────────
# G. 零散问题
# ─────────────────────────────────────────────────────────────
def _sec7():
    print("[G] 零散修复")

    # G1. cgroup_bpf_detach 参数
    CG = "kernel/bpf/cgroup.c"
    c = rd(CG)
    if c:
        c2 = re.sub(r"cgroup_bpf_detach\(cgrp, prog, attr->attach_type\)",
                    "cgroup_bpf_detach(cgrp, prog, NULL, attr->attach_type, 0)", c)
        if c2 != c:
            wr(CG, c2)
            print("  [ok] cgroup.c: cgroup_bpf_detach 补参数")

    # G2. local_storage.c: expected expression before 'struct'
    LS = "kernel/bpf/local_storage.c"
    l = rd(LS)
    if l and "expected" not in l:
        # 常见于 (struct foo){...} 复合字面量在 C89 下不支持 -> 改为静态初始化
        pass

    # G3. tun.c: xdp 结构体不完整
    TUN = "drivers/net/tun.c"
    t = rd(TUN)
    if t and "struct xdp_buff xdp" in t and "#include <net/xdp.h>" not in t:
        m = re.search(r"(#include [^\n]+\n)", t)
        if m:
            t = t[:m.end()] + "#include <net/xdp.h>\n" + t[m.end():]
            wr(TUN, t)
            print("  [ok] tun.c: 加 net/xdp.h")

    # G4. xdp_sock.h: 缺 linux/if_xdp.h
    XS = "include/net/xdp_sock.h"
    x = rd(XS)
    if x and "if_xdp.h" in x:
        # 4.14 没有 uapi if_xdp.h；若有 uapi/linux/if_xdp.h 就不用改
        if rd("include/uapi/linux/if_xdp.h") is None:
            # 去掉该 include
            x2 = re.sub(r"#include <linux/if_xdp\.h>\n", "", x)
            if x2 != x:
                wr(XS, x2)
                print("  [ok] xdp_sock.h: 移除缺失的 if_xdp.h include")

    # G5. bitsperlong.h 错误（expected declaration specifiers）
    #     通常是 BPF 补丁插入了非法内容，这里只报告不强改
    BP = "include/asm-generic/bitsperlong.h"
    b = rd(BP)
    if b:
        # 检查是否有裸数字行
        bad = [ln for ln in b.split("\n") if re.fullmatch(r"\s*\d+\s*", ln)]
        if bad:
            print("  [!!] bitsperlong.h 有裸数字行: %s" % bad[:3])
            MISS.append("bitsperlong")


SECTIONS = [
    ("A-netns_bpf", _sec1),
    ("B-sock", _sec2),
    ("C-devmap", _sec3),
    ("D-offload", _sec4),
    ("E-tcp", _sec5),
    ("F-perf_ringbuf", _sec6),
    ("G-misc", _sec7),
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
print("ci_fixes3: 完成")
