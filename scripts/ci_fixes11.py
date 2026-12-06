#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ci_fixes11.py —— 最后 20 条

  A. filter.c:88 文件作用域的 BUILD_BUG_ON
     BUILD_BUG_ON 展开成 do{}while(0)，只能出现在函数体内。
     补丁把它放在文件作用域 -> expected identifier before 'do'。
     修法：文件作用域改用 _Static_assert。
  B. events/xdp.h:142 fwd 是 void*，却用 fwd->ifindex
     修法：强转成 struct net_device *
  C. events/xdp.h:183 _bpf_dtab_netdev 重复（我的删除没生效）
  D. bpf_trace.c: group_send_sig_info 参数 3 类型不匹配 + void value
  E. list.h: net->bpf.links[] 指针（错误出现处是 list.h:407/456，
     实际报错来自宏展开，源头在 net_namespace.c）
  F. filter.c:4893 tcp_set_congestion_control 参数
  G. filter.c:5009 成员 data
  H. bpf_types.h: BPF_PROG_TYPE_XDP_kern 不完整
  I. devmap.c:284 expected statement before ')'
  J. tcp_input/tcp_cong/tcp_recovery/tcp_ipv6 的 static 声明冲突
  K. atomic.h:56 counter 成员
  L. dev.c: xdp_do_generic_redirect 参数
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
# A. 文件作用域的 BUILD_BUG_ON -> _Static_assert
# ─────────────────────────────────────────────────────────────
def _secA():
    print("[A] 文件作用域 BUILD_BUG_ON")
    # 在 build_bug.h 里给 BUILD_BUG_ON 加一个「文件作用域可用」的替代
    BB = "include/linux/build_bug.h"
    s = rd(BB)
    if s is None:
        print("  [--] 无 build_bug.h")
        return

    if "BUILD_BUG_ON_STATIC" not in s:
        block = """
/* kernel-bpf backport: BUILD_BUG_ON 展开成 do{}while(0)，只能用在函数体内。
 * 文件作用域（补丁里有这种写法）必须改用 _Static_assert。 */
#define BUILD_BUG_ON_STATIC(cond) \\
\t_Static_assert(!(cond), "BUILD_BUG_ON_STATIC failed: " #cond)
"""
        s = s.rstrip() + "\n" + block + "\n"
        wr(BB, s)
        print("  [ok] build_bug.h: 加 BUILD_BUG_ON_STATIC")

    # 把 filter.c 里文件作用域的 BUILD_BUG_ON 换成 BUILD_BUG_ON_STATIC
    FC = "net/core/filter.c"
    f = rd(FC)
    if f:
        lines = f.split("\n")
        fixed = 0
        for i, ln in enumerate(lines):
            st = ln.strip()
            if st.startswith("BUILD_BUG_ON(") and st.endswith(");"):
                # 判断是否在函数体外：往上找最近的、不以空白/注释开头的行
                depth = 0
                j = i - 1
                while j >= 0:
                    prev = lines[j].strip()
                    if prev and not prev.startswith("/*") and not prev.startswith("*"):
                        if prev.endswith("{"):
                            depth = 1
                        break
                    j -= 1
                if depth == 0:
                    # 文件作用域
                    lines[i] = ln.replace("BUILD_BUG_ON(", "BUILD_BUG_ON_STATIC(", 1)
                    fixed += 1
        if fixed:
            wr(FC, "\n".join(lines))
            print("  [ok] filter.c: %d 处文件作用域 BUILD_BUG_ON -> _STATIC" % fixed)
        else:
            print("  [i] filter.c 未发现文件作用域 BUILD_BUG_ON（可能已处理）")


# ─────────────────────────────────────────────────────────────
# B. events/xdp.h fwd->ifindex
# ─────────────────────────────────────────────────────────────
def _secB():
    print("[B] events/xdp.h fwd->ifindex")
    TX = "include/trace/events/xdp.h"
    s = rd(TX)
    if s is None:
        print("  [--] 无 events/xdp.h")
        return
    orig = s

    # fwd 是 void*（因为 _trace_xdp_redirect_map 传 fwd = ri->tgt_value）
    s = s.replace("fwd ? fwd->ifindex : 0",
                  "fwd ? ((struct net_device *)fwd)->ifindex : 0")

    if s != orig:
        wr(TX, s)
        print("  [ok] events/xdp.h: fwd 强转 net_device*")


# ─────────────────────────────────────────────────────────────
# C. events/xdp.h _bpf_dtab_netdev 重复
# ─────────────────────────────────────────────────────────────
def _secC():
    print("[C] events/xdp.h _bpf_dtab_netdev")
    TX = "include/trace/events/xdp.h"
    s = rd(TX)
    if s is None:
        return

    # 找出所有定义（用非贪婪且不跨块的方式）
    pat = re.compile(r"struct _bpf_dtab_netdev \{((?:[^{}]|\{[^{}]*\})*?)\};", re.S)
    ms = list(pat.finditer(s))
    if len(ms) > 1:
        # 保留最后一个（或是第一个），删掉其余的
        for m in reversed(ms[1:]):
            s = s[:m.start()] + "/* kernel-bpf: 重复定义已删除 */" + s[m.end():]
        wr(TX, s)
        print("  [ok] events/xdp.h: 删除 %d 个重复 _bpf_dtab_netdev" % (len(ms) - 1))
    elif len(ms) == 1:
        print("  [--] 只有 1 份定义")
    else:
        print("  [--] 未找到定义")


# ─────────────────────────────────────────────────────────────
# D. bpf_trace.c 剩余
# ─────────────────────────────────────────────────────────────
def _secD():
    print("[D] bpf_trace.c 剩余")
    BT = "kernel/trace/bpf_trace.c"
    s = rd(BT)
    if s is None:
        print("  [--] 无 bpf_trace.c")
        return

    # D1. group_send_sig_info 第 3 参类型不匹配
    #     4.14: int group_send_sig_info(int sig, struct siginfo *info,
    #                                    struct task_struct *p, enum pid_type type)
    #     实际错误是「参数 3」，说明我上轮把它改成 3 参了，
    #     但 4.14 其实是 4 参 -> 改回 4 参
    orig = s
    s = re.sub(
        r"group_send_sig_info\((\w+->sig|\w+),\s*([A-Z_0-9]+),\s*(\w+->task|\w+),\s*(\w+->type|\w+)\)",
        r"group_send_sig_info(\1, \2, \3, \4)", s)

    # 如果现在只有 3 参，补第 4 个
    s = re.sub(
        r"group_send_sig_info\(([^,()]+),\s*([A-Z_0-9]+),\s*([^,()]+)\)",
        r"group_send_sig_info(\1, \2, \3, PIDTYPE_PID)", s)

    if s != orig:
        wr(BT, s)
        print("  [ok] bpf_trace.c: group_send_sig_info 恢复 4 参")

    # D2. void value not ignored
    #     找形如 "ret = <void 函数>(" 或 "= bpf_prog_array_copy("
    lines = s.split("\n")
    for i, ln in enumerate(lines):
        m = re.search(r"=\s*(bpf_prog_array_copy|bpf_prog_array_free)\s*\(", ln)
        if m:
            fn = m.group(1)
            print("  [i] 第 %d 行: 使用 %s 的返回值: %s" % (i+1, fn, ln.strip()[:80]))
            # 这两个函数在 4.14 返回 void -> 去掉赋值
            m2 = re.match(r"(\s*)(\w+)\s*=\s*(.*)$", ln)
            if m2:
                lines[i] = m2.group(1) + m2.group(3)
                print("  [ok] bpf_trace.c: 去掉 void 返回值赋值 (第 %d 行)" % (i+1))
                s = "\n".join(lines)
                wr(BT, s)


# ─────────────────────────────────────────────────────────────
# E. net->bpf.links[] 指针（在 .c 里修）
# ─────────────────────────────────────────────────────────────
def _secE():
    print("[E] net->bpf.links[]")
    for f in ["kernel/bpf/net_namespace.c", "kernel/bpf/syscall.c",
              "kernel/bpf/cgroup.c", "net/core/filter.c", "kernel/bpf/offload.c"]:
        s = rd(f)
        if s is None:
            continue
        orig = s
        s = re.sub(r"(net->bpf\.links\[[^\]]+\])\s*\.", r"\1->", s)
        s = re.sub(r"(net->bpf\.progs\[[^\]]+\])\s*\.", r"\1->", s)
        if s != orig:
            wr(f, s)
            print("  [ok] %s: links/progs 指针化" % f)


# ─────────────────────────────────────────────────────────────
# F. filter.c tcp_set_congestion_control
# ─────────────────────────────────────────────────────────────
def _secF():
    print("[F] filter.c tcp_set_congestion_control")
    FC = "net/core/filter.c"
    s = rd(FC)
    if s is None:
        return
    # 错误: too few arguments，说明调用少于声明（5 参）
    m = re.search(r"tcp_set_congestion_control\(([^;]*?)\)\s*;", s)
    if m:
        args = m.group(1)
        n = args.count(",") + 1
        print("  [i] filter.c 调用参数个数: %d" % n)
        if n == 3:
            # (sk, name, cap_net_admin) -> 补 load/reinit
            s = s.replace("tcp_set_congestion_control(" + args + ");",
                          "tcp_set_congestion_control(" + args + ", false, true);", 1)
            wr(FC, s)
            print("  [ok] filter.c: tcp_set_congestion_control 补参数")


# ─────────────────────────────────────────────────────────────
# G. filter.c:5009 成员 data
# ─────────────────────────────────────────────────────────────
def _secG():
    print("[G] filter.c 成员 data")
    FC = "net/core/filter.c"
    s = rd(FC)
    if s is None:
        return
    lines = s.split("\n")
    if len(lines) >= 5009:
        print("  [i] 第 5009 行: %s" % lines[5008].strip()[:100])
        # 常见: bpf_skb->data 或 cb->data
        # 如果是 ((struct bpf_skb_data_end *)skb->cb)->data 这类，需确保结构体定义
    # 确保 filter.h 里 bpf_skb_data_end 有 data 成员
    FH = "include/linux/filter.h"
    h = rd(FH)
    if h and "struct bpf_skb_data_end {" in h:
        m = re.search(r"struct bpf_skb_data_end \{((?:[^{}]|\{[^{}]*\})*?)\};", h, re.S)
        if m and "void *data" not in m.group(1) and "data;" not in m.group(1):
            h = h[:m.start(1)] + m.group(1).rstrip() + "\n\tvoid *data;\n\tvoid *data_end;" + h[m.end(1):]
            wr(FH, h)
            print("  [ok] filter.h: bpf_skb_data_end 加 data/data_end")


# ─────────────────────────────────────────────────────────────
# H. bpf_types.h BPF_PROG_TYPE_XDP_kern 不完整
# ─────────────────────────────────────────────────────────────
def _secH():
    print("[H] bpf_types.h XDP_kern")
    BH = "include/linux/bpf.h"
    s = rd(BH)
    if s is None:
        return
    # bpf_types.h 里 BPF_PROG_TYPE_XDP 的 kern_ctx_type 是 struct xdp_buff
    if "struct xdp_buff;" not in s:
        anchor = "#include <uapi/linux/bpf.h>"
        s = s.replace(anchor, anchor + "\n\nstruct xdp_buff;", 1)
        wr(BH, s)
        print("  [ok] bpf.h: 前向声明 struct xdp_buff")
    else:
        print("  [--] 已有 xdp_buff 前向声明")


# ─────────────────────────────────────────────────────────────
# I. devmap.c 284
# ─────────────────────────────────────────────────────────────
def _secI():
    print("[I] devmap.c hlist")
    DM = "kernel/bpf/devmap.c"
    s = rd(DM)
    if s is None:
        return
    orig = s
    # hlist_for_each_entry_rcu(dev, head, index_hlist,) -> 去尾逗号
    s = re.sub(r"(hlist_for_each_entry_rcu\([^)]*?),\s*\)", r"\1)", s)
    # 或 (dev, head, index_hlist, lockdep...) 多参数 -> 去掉第 4 个
    s = re.sub(
        r"hlist_for_each_entry_rcu\(([^,]+),\s*([^,]+),\s*([^,]+),\s*[^)]+\)",
        r"hlist_for_each_entry_rcu(\1, \2, \3)", s)
    if s != orig:
        wr(DM, s)
        print("  [ok] devmap.c: hlist 参数修正")


# ─────────────────────────────────────────────────────────────
# J. static 声明冲突
# ─────────────────────────────────────────────────────────────
def _secJ():
    print("[J] static 声明冲突")
    # tcp_check_space / tcp_v6_early_demux / tcp_rack_mark_lost /
    # tcp_set_default_congestion_control
    # 这些都是 .c 里定义为 static，但头文件里有非 static 声明
    pairs = [
        ("net/ipv4/tcp_input.c", "include/net/tcp.h", "tcp_check_space"),
        ("net/ipv6/tcp_ipv6.c", "include/net/tcp.h", "tcp_v6_early_demux"),
        ("net/ipv4/tcp_recovery.c", "include/net/tcp.h", "tcp_rack_mark_lost"),
    ]
    for cf, hf, fn in pairs:
        h = rd(hf)
        if h is None:
            continue
        # 删除头文件里的非 static 声明
        pat = re.compile(r"^[^\n]*\b%s\s*\([^;]*\);\n" % fn, re.M)
        if pat.search(h):
            h2 = pat.sub("/* kernel-bpf: %s 在 .c 里是 static，头文件不声明 */\n" % fn, h)
            wr(hf, h2)
            print("  [ok] %s: 移除 %s 的非 static 声明" % (hf, fn))

    # tcp_cong.c: tcp_set_default_congestion_control 定义为 int(const char *)
    #  头文件若声明 2 参会冲突 -> 与 .c 一致
    TH = "include/net/tcp.h"
    s = rd(TH)
    if s:
        orig = s
        s = re.sub(r"int tcp_set_default_congestion_control\([^)]*\);",
                   "int tcp_set_default_congestion_control(const char *name);", s)
        s = re.sub(r"int tcp_set_congestion_control\([^)]*\);",
                   "int tcp_set_congestion_control(struct sock *sk, const char *name,\n"
                   "\t\t\t\t bool load, bool reinit, bool cap_net_admin);", s)
        if s != orig:
            wr(TH, s)
            print("  [ok] tcp.h: cong 声明与 .c 对齐")


# ─────────────────────────────────────────────────────────────
# K. atomic.h counter
# ─────────────────────────────────────────────────────────────
def _secK():
    print("[K] atomic.h counter")
    # 错误: request for member 'counter' in something not a structure
    # 通常是 atomic_read(ptr) 里 ptr 不是 atomic_t*
    # 比如 atomic_read(&work->irq_work.flags) —— flags 是 unsigned long
    # 我在 ci_fixes2 里改过 stackmap，但可能还有别处
    for f in ["kernel/bpf/stackmap.c", "kernel/bpf/cpumap.c", "kernel/bpf/devmap.c"]:
        s = rd(f)
        if s is None:
            continue
        orig = s
        s = s.replace("atomic_read(&work->irq_work.flags)",
                      "READ_ONCE(work->irq_work.flags)")
        if s != orig:
            wr(f, s)
            print("  [ok] %s: atomic_read(flags) -> READ_ONCE" % f)


# ─────────────────────────────────────────────────────────────
# L. dev.c xdp_do_generic_redirect
# ─────────────────────────────────────────────────────────────
def _secL():
    print("[L] dev.c xdp_do_generic_redirect")
    DEV = "net/core/dev.c"
    s = rd(DEV)
    if s is None:
        return
    orig = s
    # 4.14 原型: int xdp_do_generic_redirect(struct net_device *dev,
    #                                        struct sk_buff *skb,
    #                                        struct bpf_prog *xdp_prog)
    # 补丁可能传了 xdp_buff
    m = re.search(r"xdp_do_generic_redirect\(([^;]*?)\)\s*;", s, re.S)
    if m:
        n = m.group(1).count(",") + 1
        print("  [i] dev.c 调用参数个数: %d" % n)
        if n == 4:
            # (dev, skb, xdp, prog) -> (dev, skb, prog)
            s = re.sub(
                r"xdp_do_generic_redirect\(([^,]+),\s*([^,]+),\s*([^,]+),\s*([^)]+)\)",
                r"xdp_do_generic_redirect(\1, \2, \4)", s)
    if s != orig:
        wr(DEV, s)
        print("  [ok] dev.c: xdp_do_generic_redirect 4 -> 3 参")


SECTIONS = [
    ("A-file_scope_assert", _secA),
    ("B-trace_fwd", _secB),
    ("C-trace_dup", _secC),
    ("D-bpf_trace", _secD),
    ("E-net_bpf", _secE),
    ("F-filter_cong", _secF),
    ("G-skb_data", _secG),
    ("H-xdp_buff", _secH),
    ("I-devmap", _secI),
    ("J-static", _secJ),
    ("K-atomic", _secK),
    ("L-dev", _secL),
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
print("ci_fixes11: 完成")
