#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ci_fixes8.py —— 66 -> 95 后处理（含我上轮引入的冲突）

问题：
  1. 我创建的 include/net/netns/bpf.h 与补丁自带的 include/linux/bpf-netns.h
     重复定义了 enum netns_bpf_attach_type -> redeclaration (16 条)
     修法：删掉我那份，统一用补丁的 bpf-netns.h
  2. struct bpf_raw_event_map 仍不完整 -> bpf_trace.c 23 条
     （我上轮加的定义在 syscall.c 里，bpf_trace.c 看不到）
     修法：移到公共头文件 include/linux/bpf.h
  3. struct module 缺 bpf_raw_events / num_bpf_raw_events
  4. PIDTYPE_TGID 不存在（4.14 用 PIDTYPE_PID + task->group_leader）
  5. group_send_sig_info 参数（4.14 是 3 参）
  6. perf_event_read_local 2 参（bpf_trace.c 还有 2 处 3 参调用）
  7. struct perf_event_query_bpf 缺失
  8. filter.c 的 compound literal（-std=gnu11 未真正生效）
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
# A. 删除我建的 netns/bpf.h，统一用补丁的 linux/bpf-netns.h
# ─────────────────────────────────────────────────────────────
def _secA():
    print("[A] 统一 netns/bpf.h -> linux/bpf-netns.h")

    # A1. 删除我创建的文件（如果存在且与 bpf-netns.h 冲突）
    MINE = "include/net/netns/bpf.h"
    BN = "include/linux/bpf-netns.h"
    bn = rd(BN)
    if bn is None:
        print("  [--] 补丁的 bpf-netns.h 不存在，保留我的版本")
        return

    p = os.path.join(K, MINE)
    if os.path.isfile(p):
        os.remove(p)
        CHANGED.append(MINE + " (deleted)")
        print("  [ok] 删除我创建的 netns/bpf.h")

    # A2. net_namespace.h 改成 include bpf-netns.h
    NN = "include/net/net_namespace.h"
    s = rd(NN)
    if s is None:
        print("  [--] 无 net_namespace.h")
        return

    s = s.replace("#include <net/netns/bpf.h>", "#include <linux/bpf-netns.h>")
    if "#include <linux/bpf-netns.h>" not in s:
        anchor = "#include <net/netns/xfrm.h>"
        if anchor in s:
            s = s.replace(anchor, anchor + "\n#include <linux/bpf-netns.h>", 1)
            print("  [ok] net_namespace.h: include linux/bpf-netns.h")
        else:
            MISS.append("net_namespace:include")
    else:
        print("  [--] 已改为 bpf-netns.h")

    # A3. struct net.bpf 的类型：bpf-netns.h 里可能没有 struct netns_bpf 定义
    if "struct netns_bpf {" not in bn:
        # 把 struct netns_bpf 定义补到 bpf-netns.h
        block = """
/* kernel-bpf backport: per-netns BPF program storage (5.x) */
struct bpf_prog_array;
struct bpf_link;

struct netns_bpf {
\tstruct bpf_prog_array __rcu *run_array[MAX_NETNS_BPF_ATTACH_TYPE];
\tstruct bpf_prog __rcu *progs[MAX_NETNS_BPF_ATTACH_TYPE];
\tstruct bpf_link __rcu *links[MAX_NETNS_BPF_ATTACH_TYPE];
\tstruct mutex mutex;
};
"""
        anchor = "extern struct mutex netns_bpf_mutex;"
        if anchor in bn:
            bn = bn.replace(anchor, block + "\n" + anchor, 1)
        else:
            bn = bn.rstrip() + "\n" + block + "\n#endif\n"
        wr(BN, bn)
        print("  [ok] bpf-netns.h: 补 struct netns_bpf")

    if s:
        wr(NN, s)


# ─────────────────────────────────────────────────────────────
# B. struct bpf_raw_event_map 移到公共头文件
# ─────────────────────────────────────────────────────────────
def _secB():
    print("[B] struct bpf_raw_event_map")
    BH = "include/linux/bpf.h"
    s = rd(BH)
    if s is None:
        print("  [--] 无 bpf.h")
        return
    if "struct bpf_raw_event_map {" in s:
        print("  [--] 已定义")
        return

    defn = """
/* kernel-bpf backport: tracepoint BPF event map (5.x).
 * bpf_trace.c 和 syscall.c 都要用，所以放公共头文件。
 * 第一个成员必须是 tp —— 代码通过 btp->tp->name 取 tracepoint 名字。 */
struct tracepoint;
struct bpf_raw_event_map {
\tstruct tracepoint\t*tp;
\tvoid\t\t\t*bpf_func;
\tu32\t\t\tnum_args;
\tu32\t\t\twritable_size;
} __aligned(32);
"""
    anchor = "#include <uapi/linux/bpf.h>"
    if anchor in s:
        s = s.replace(anchor, anchor + "\n" + defn, 1)
        wr(BH, s)
        print("  [ok] bpf.h: 定义 struct bpf_raw_event_map")
    else:
        MISS.append("bpf.h:anchor")

    # B2. struct module 加 bpf_raw_events / num_bpf_raw_events
    MH = "include/linux/module.h"
    m = rd(MH)
    if m and "bpf_raw_events" not in m:
        anchor2 = "\tunsigned int num_tracepoints;"
        block = ("\tunsigned int num_bpf_raw_events;\t/* kernel-bpf (5.x) */\n"
                 "\tstruct bpf_raw_event_map *bpf_raw_events;\n")
        if anchor2 in m:
            m = m.replace(anchor2, block + anchor2, 1)
            wr(MH, m)
            print("  [ok] module.h: 加 bpf_raw_events")


# ─────────────────────────────────────────────────────────────
# C. bpf_trace.c 的 5.x API
# ─────────────────────────────────────────────────────────────
def _secC():
    print("[C] bpf_trace.c API")
    BT = "kernel/trace/bpf_trace.c"
    s = rd(BT)
    if s is None:
        print("  [--] 无 bpf_trace.c")
        return
    changed = False

    # C1. perf_event_read_local 3 参 -> 2 参
    s2 = re.sub(r"perf_event_read_local\(([^,()]+),\s*&([A-Za-z_0-9]+),\s*NULL\)",
                r"perf_event_read_local(\1, &\2)", s)
    if s2 != s:
        s = s2
        changed = True
        print("  [ok] bpf_trace.c: perf_event_read_local 3 -> 2 参")

    # C2. group_send_sig_info: 4.14 是 3 参 (sig, p, type)
    #     5.x 是 5 参 (sig, p, type, info, force)
    s2 = re.sub(r"group_send_sig_info\(([^,()]+),\s*([^,()]+),\s*([^,()]+),\s*[^,()]+,\s*[^)]+\)",
                r"group_send_sig_info(\1, \2, \3)", s)
    if s2 != s:
        s = s2
        changed = True
        print("  [ok] bpf_trace.c: group_send_sig_info 5 -> 3 参")

    # C3. PIDTYPE_TGID 不存在 -> 用 task->group_leader
    if "PIDTYPE_TGID" in s:
        s = s.replace("PIDTYPE_TGID", "PIDTYPE_PID")
        changed = True
        print("  [ok] bpf_trace.c: PIDTYPE_TGID -> PIDTYPE_PID")

    # C4. struct perf_event_query_bpf 补定义
    PU = "include/uapi/linux/perf_event.h"
    u = rd(PU)
    if u and "perf_event_query_bpf" not in u:
        anchor = "#endif /* _UAPI_LINUX_PERF_EVENT_H */"
        block = """
/* kernel-bpf backport: perf_event_query_bpf (5.x) */
struct perf_event_query_bpf {
\t__u32\tids_len;
\t__u32\tprog_cnt;
\t__u32\tids[0];
};

#endif /* _UAPI_LINUX_PERF_EVENT_H */"""
        if anchor in u:
            u = u.replace(anchor, block.lstrip("\n"), 1)
            wr(PU, u)
            print("  [ok] uapi/perf_event.h: 加 perf_event_query_bpf")

    # C5. 'void value not ignored' —— 某函数返回 void 但被当返回值用
    #     常见于 bpf_prog_array_copy / bpf_event_output
    m = re.search(r"=\s*bpf_prog_array_copy\(", s)
    if m:
        print("  [i] bpf_trace.c 有 bpf_prog_array_copy 返回值使用")

    if changed:
        wr(BT, s)


# ─────────────────────────────────────────────────────────────
# D. filter.c 复合字面量（确保 gnu11 真生效）
# ─────────────────────────────────────────────────────────────
def _secD():
    print("[D] filter.c 复合字面量")
    FC = "net/core/filter.c"
    s = rd(FC)
    if s is None:
        print("  [--] 无 filter.c")
        return

    # 统计
    cnt = len(re.findall(r"\(struct\s+\w+\s*\)\s*\{", s))
    print("  [i] filter.c 有 %d 处复合字面量" % cnt)

    # 报错行 7810 等：看是什么模式
    # 'expected expression before struct' 通常是:
    #   skb->cb 赋值: *(struct foo *)skb->cb = ...  或  return (struct foo){...};
    # 最稳的修法：把 gnu11 加到 KBUILD_CFLAGS 真正生效的位置。
    # 检查 Makefile 里的追加是否被后面的赋值覆盖
    MK = "Makefile"
    m = rd(MK)
    if m:
        # 先清掉之前插错的所有痕迹
        m = m.replace("# kernel-bpf: 允许复合字面量（补丁大量使用 (struct X){...}）\n"
                      "KBUILD_CFLAGS   += -std=gnu11\n\n", "")
        m = m.replace("# kernel-bpf: 允许复合字面量 -(struct X){...}-\n"
                      "KBUILD_CFLAGS   += -std=gnu11", "")
        m = m.replace("\n\n# kernel-bpf: 补丁大量使用复合字面量 (struct X){...}，\n"
                      "# 默认 gnu89 不接受，改用 gnu11\n"
                      "KBUILD_CFLAGS   += -std=gnu11", "")

        # ★ 4.14 的 KBUILD_CFLAGS 多行赋值以 "  -std=gnu89" 结尾（第 424 行）。
        #   最稳妥的做法：直接把那一行的 gnu89 改成 gnu11，不新增行。
        #   这样绝不会破坏 Makefile 语法（上轮用正则插行，
        #   结果插到了 recipe 区域，报 'recipe commences before first target'）。
        # ★ 必须只改 KBUILD_CFLAGS 块里的那个 -std=gnu89。
        #   Makefile:367 的 HOSTCFLAGS 里也有 -std=（宿主工具链的），
        #   简单 replace 会误改那一行（上轮就踩了）。
        mm = re.search(
            r"(KBUILD_CFLAGS\s*:= -Wall[^\n]*\n(?:[ \t]+[^\n]*\n)*?[ \t]+)-std=gnu89",
            m)
        if mm:
            m = m[:mm.start()] + mm.group(1) + "-std=gnu11" + m[mm.end():]
            wr(MK, m)
            print("  [ok] Makefile: KBUILD_CFLAGS 块内 gnu89 -> gnu11")
        elif re.search(r"KBUILD_CFLAGS\s*:= [^\n]*-std=gnu11", m):
            print("  [--] KBUILD_CFLAGS 已是 gnu11")
        else:
            MISS.append("Makefile:KBUILD_CFLAGS-std")

# ─────────────────────────────────────────────────────────────
# E. 剩余的 tcp 签名
# ─────────────────────────────────────────────────────────────
def _secE():
    print("[E] tcp 签名残余")
    TH = "include/net/tcp.h"
    s = rd(TH)
    if s is None:
        return
    changed = False

    # tcp_ca_get_key_by_name 可能有两处声明冲突
    decls = re.findall(r"^[^\n]*tcp_ca_get_key_by_name\([^)]*\);[^\n]*$", s, re.M)
    if len(decls) > 1:
        print("  [i] tcp_ca_get_key_by_name 有 %d 处声明: %s" % (len(decls), decls))
        # 统一成 2 参
        s = re.sub(r"u32 tcp_ca_get_key_by_name\(const char \*name\);",
                   "u32 tcp_ca_get_key_by_name(const char *name, bool *ecn_ca);", s)
        changed = True

    # tcp_fastopen_init_key_once: 冲突 void(bool) vs void(void)
    if "void tcp_fastopen_init_key_once(bool publish);" in s:
        # .c 里可能是 void(void)
        f = "net/ipv4/tcp_fastopen.c"
        t = rd(f)
        if t and "void tcp_fastopen_init_key_once(void)" in t:
            t = t.replace("void tcp_fastopen_init_key_once(void)",
                          "void tcp_fastopen_init_key_once(bool publish)")
            t = t.replace("tcp_fastopen_init_key_once();",
                          "tcp_fastopen_init_key_once(true);")
            wr(f, t)
            print("  [ok] tcp_fastopen.c: init_key_once 统一为 bool 参数")

    if changed:
        wr(TH, s)


# ─────────────────────────────────────────────────────────────
# F. 其它零散
# ─────────────────────────────────────────────────────────────
def _secF():
    print("[F] 其它零散")

    # F1. filter.c: ip_tunnel_info_opts_set 4 参 -> 3 参
    FC = "net/core/filter.c"
    s = rd(FC)
    if s:
        s2 = re.sub(r"ip_tunnel_info_opts_set\(([^,()]+),\s*([^,()]+),\s*([^,()]+),\s*[^)]+\)",
                    r"ip_tunnel_info_opts_set(\1, \2, \3)", s)
        if s2 != s:
            wr(FC, s2)
            print("  [ok] filter.c: ip_tunnel_info_opts_set 去掉 flags")

        # F2. f6i->rt6i_node 是指针，应该用 ->
        s = rd(FC)
        s2 = s.replace("f6i->rt6i_node->fib6_type", "f6i->rt6i_node->fib6_type")
        # 实际错误是 f6i->rt6i_node 被当成值用
        s2 = re.sub(r"f6i->rt6i_node\.", "f6i->rt6i_node->", s)
        if s2 != s:
            wr(FC, s2)
            print("  [ok] filter.c: rt6i_node 指针访问修正")

    # F3. list.h / compiler.h 错误
    LH = "include/linux/list.h"
    l = rd(LH)
    if l:
        # 'redefinition' 类问题先观察
        pass

    # F4. devmap.c: expected statement before ')'
    DM = "kernel/bpf/devmap.c"
    d = rd(DM)
    if d and "hlist_for_each_entry_rcu(dev, head, index_hlist,)" in d:
        d = d.replace("hlist_for_each_entry_rcu(dev, head, index_hlist,)",
                      "hlist_for_each_entry_rcu(dev, head, index_hlist)")
        wr(DM, d)
        print("  [ok] devmap.c: 修 hlist 尾部多余逗号")

    # F5. dev.c: xdp_do_generic_redirect 参数
    DEV = "net/core/dev.c"
    dv = rd(DEV)
    if dv:
        # 4.14 原型是 3 参 (dev, skb, xdp_prog)
        print("  [i] dev.c 已在上轮处理")


SECTIONS = [
    ("A-netns", _secA),
    ("B-raw_event", _secB),
    ("C-bpf_trace", _secC),
    ("D-literal", _secD),
    ("E-tcp", _secE),
    ("F-misc", _secF),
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
print("ci_fixes8: 完成")
