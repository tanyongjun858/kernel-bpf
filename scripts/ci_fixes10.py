#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ci_fixes10.py —— 64 -> 47 后处理

重点：纠正前几轮基于错误假设写下的修复。

  A. bpf-netns.h enum 三重定义
     ci_fixes3 往 net_namespace.c 插过一份 enum，而补丁的 bpf-netns.h
     已经有定义 -> redeclaration。删掉 ci_fixes3 插的那份。
  B. perf_event_read_local / group_send_sig_info 参数
     补丁实际是 4 参调用（我看错了），4.14 是 2 参 / 3 参。
  C. tcp_cong / tcp_fastopen：.c 里的定义与 .h 声明不一致
  D. syscall.c 的 bpf_raw_event_map 重复（上轮正则没中）
  E. events/xdp.h _bpf_dtab_netdev 重复 + ifindex
  F. sk_skb_cb 没有 data 成员
  G. net->bpf.links[] 指针（在 list.h 里？实际是 net_namespace.c）
  H. rt6_info 没有 rt6i_lwtstate/rt6i_dev
  I. filter.c:5009 成员 data
  J. 其它：compiler.h do/while、devmap 逗号、xdp 参数、neigh_output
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
# A. 删除 ci_fixes3 插入的 enum 副本
#    net_namespace.c:8 有一份（ci_fixes3 的 A3b 插的），
#    bpf-netns.h 也有一份 -> redeclaration。
#    用非常宽松的匹配，确保任何形式的重复 enum 都被删掉。
# ─────────────────────────────────────────────────────────────
def _secA():
    print("[A] 删除 net_namespace.c 里的 enum 副本")
    NN = "kernel/bpf/net_namespace.c"
    s = rd(NN)
    if s is None:
        print("  [--] 无 net_namespace.c")
        return

    bn = rd("include/linux/bpf-netns.h")
    if bn is None or "enum netns_bpf_attach_type {" not in bn:
        print("  [--] bpf-netns.h 没有 enum，不删")
        return

    removed = 0
    # 宽松匹配：任何 enum netns_bpf_attach_type { ... }; 在 .c 里都是多余的
    while True:
        m = re.search(r"(?:/\*(?:(?!\*/).)*?\*/\s*)?"
                      r"(?:#ifndef[^\n]*\n#define[^\n]*\n)?"
                      r"enum netns_bpf_attach_type \{.*?\n\};\s*"
                      r"(?:#endif[^\n]*\n)?", s, re.S)
        if not m:
            break
        s = s[:m.start()] + "/* kernel-bpf: enum 定义在 linux/bpf-netns.h */\n" + s[m.end():]
        removed += 1
        if removed > 3:
            break

    if removed:
        wr(NN, s)
        print("  [ok] net_namespace.c: 删除 %d 处重复 enum" % removed)
    else:
        print("  [--] 未找到 enum 定义")

    # 同时确保 include bpf-netns.h（enum 从这里来）
    if "#include <linux/bpf-netns.h>" not in s:
        m = re.search(r"(#include <[^>]+>\n)", s)
        if m:
            s = s[:m.end()] + "#include <linux/bpf-netns.h>\n" + s[m.end():]
            wr(NN, s)
            print("  [ok] net_namespace.c: include bpf-netns.h")


# ─────────────────────────────────────────────────────────────
# B. perf_event_read_local 4 参 -> 2 参；group_send_sig_info 4 参 -> 3 参
# ─────────────────────────────────────────────────────────────
def _secB():
    print("[B] bpf_trace.c 参数")
    BT = "kernel/trace/bpf_trace.c"
    s = rd(BT)
    if s is None:
        print("  [--] 无 bpf_trace.c")
        return
    changed = False

    # B1. perf_event_read_local：4 参 (event, value, enabled, running) -> 2 参
    #     补丁实际写法: perf_event_read_local(ee->event, value, enabled, running)
    pat4 = re.compile(
        r"perf_event_read_local\(([^,()]+(?:->[A-Za-z_0-9]+)?),\s*"
        r"([^,()]+(?:->[A-Za-z_0-9]+)?),\s*[^,()]+,\s*[^)]+\)")
    def rep4(m):
        return "perf_event_read_local(%s, %s)" % (m.group(1), m.group(2))
    s2 = pat4.sub(rep4, s)
    if s2 != s:
        s = s2
        changed = True
        print("  [ok] bpf_trace.c: perf_event_read_local 4 -> 2 参")

    # 3 参变体
    s2 = re.sub(r"perf_event_read_local\(([^,()]+(?:->[A-Za-z_0-9]+)?),\s*"
                r"([^,()]+(?:->[A-Za-z_0-9]+)?),\s*[^,()]+\)",
                r"perf_event_read_local(\1, \2)", s)
    if s2 != s:
        s = s2
        changed = True
        print("  [ok] bpf_trace.c: perf_event_read_local 3 -> 2 参")

    # B2. group_send_sig_info：4 参 (sig, info, p, type) -> 3 参 (sig, p, type)
    #     补丁: group_send_sig_info(work->sig, SEND_SIG_PRIV, work->task, work->type)
    pat = re.compile(
        r"group_send_sig_info\(([^,()]+),\s*[A-Z_0-9]+,\s*([^,()]+),\s*([^)]+)\)")
    s2 = pat.sub(r"group_send_sig_info(\1, \2, \3)", s)
    if s2 != s:
        s = s2
        changed = True
        print("  [ok] bpf_trace.c: group_send_sig_info 4 -> 3 参")

    # B3. 'void value not ignored' —— 找 = 后面接 void 函数
    m = re.search(r"(\w+)\s*=\s*(bpf_prog_array_copy|bpf_prog_array_free)\(", s)
    if m:
        print("  [i] bpf_trace.c: %s = %s(...) 可能返回 void" % (m.group(1), m.group(2)))

    if changed:
        wr(BT, s)


# ─────────────────────────────────────────────────────────────
# C. tcp_cong / tcp_fastopen 定义与声明对齐
# ─────────────────────────────────────────────────────────────
def _secC():
    print("[C] tcp_cong / tcp_fastopen")
    TH = "include/net/tcp.h"
    s = rd(TH)
    if s is None:
        return
    orig = s
    changed = False

    # C1. tcp_ca_get_key_by_name: 头文件声明必须与 .c 一致 (2 参)
    if "u32 tcp_ca_get_key_by_name(const char *name, bool *ecn_ca);" not in s:
        s = re.sub(r"u32 tcp_ca_get_key_by_name\([^)]*\);",
                   "u32 tcp_ca_get_key_by_name(const char *name, bool *ecn_ca);", s)
        changed = True

    # C2. tcp_set_default_congestion_control: .c 是 int(const char *)
    #     头文件若声明 2 参会冲突 -> 与 .c 保持一致（1 参）
    s = re.sub(r"int tcp_set_default_congestion_control\(const char \*name, bool load\);",
               "int tcp_set_default_congestion_control(const char *name);", s)

    # C3. tcp_get_default_congestion_control: void(char *)
    s = re.sub(r"void tcp_get_default_congestion_control\([^)]*\);",
               "void tcp_get_default_congestion_control(char *name);", s)

    # C4. tcp_set_congestion_control: .c 是 5 参
    if "int tcp_set_congestion_control(struct sock *sk, const char *name,\n" not in s:
        s = re.sub(r"int tcp_set_congestion_control\([^)]*\);",
                   "int tcp_set_congestion_control(struct sock *sk, const char *name,\n"
                   "\t\t\t\t bool load, bool reinit, bool cap_net_admin);", s)

    # C5. tcp_fastopen_init_key_once: .c 是 void(bool)
    s = re.sub(r"void tcp_fastopen_init_key_once\([^)]*\);",
               "void tcp_fastopen_init_key_once(bool publish);", s)

    # C6. tcp_fastopen_reset_cipher: .c 是 int(void *, unsigned int)
    s = re.sub(r"int tcp_fastopen_reset_cipher\([^)]*\);",
               "int tcp_fastopen_reset_cipher(void *key, unsigned int len);", s)

    # C7. tcp_fastopen_cache_get: .c 是 5 参
    s = re.sub(
        r"void tcp_fastopen_cache_get\([^)]*\);",
        "void tcp_fastopen_cache_get(struct sock *sk, u16 *mss,\n"
        "\t\t\t    struct tcp_fastopen_cookie *cookie,\n"
        "\t\t\t    int *syn_loss, unsigned long *last_syn_loss);", s)

    if s != orig:
        wr(TH, s)
        print("  [ok] tcp.h: cong/fastopen 声明与实现对齐")

    # C8. sysctl_net_ipv4.c 调用补参数
    S = "net/ipv4/sysctl_net_ipv4.c"
    t = rd(S)
    if t:
        t2 = re.sub(r"tcp_set_default_congestion_control\(([^,()]+)\)",
                    r"tcp_set_default_congestion_control(\1)", t)
        t2 = re.sub(r"tcp_fastopen_reset_cipher\(\)",
                    r"tcp_fastopen_reset_cipher(NULL, 0)", t2)
        if t2 != t:
            wr(S, t2)
            print("  [ok] sysctl_net_ipv4.c: 调用补参数")

    # C9. fib_semantics.c 的 tcp_ca_get_key_by_name 补参
    FS = "net/ipv4/fib_semantics.c"
    f = rd(FS)
    if f:
        f2 = re.sub(r"tcp_ca_get_key_by_name\(([^,()]+)\)",
                    r"tcp_ca_get_key_by_name(\1, NULL)", f)
        if f2 != f:
            wr(FS, f2)
            print("  [ok] fib_semantics.c: tcp_ca_get_key_by_name 补 NULL")


# ─────────────────────────────────────────────────────────────
# D. syscall.c bpf_raw_event_map 重复（用更宽的正则）
# ─────────────────────────────────────────────────────────────
def _secD():
    print("[D] syscall.c bpf_raw_event_map")
    SC = "kernel/bpf/syscall.c"
    s = rd(SC)
    if s is None:
        print("  [--] 无 syscall.c")
        return

    bh = rd("include/linux/bpf.h")
    if bh is None or "struct bpf_raw_event_map {" not in bh:
        print("  [--] bpf.h 没有定义，跳过")
        return

    # ★ 只删「struct bpf_raw_event_map { ... };」本身，绝不能跨到别的块。
    #   上一版用 .*? + re.S，从 bpf_map_types[] 初始化的 '{' 一路吃到它的 '}'，
    #   把整段 bpf_map_types 数组定义删了 -> bpf_map_types undeclared (283 条)。
    #   现在限定：块内只允许出现非 '}' 的成员行，且必须以 '};' 结尾。
    m = re.search(
        r"struct bpf_raw_event_map\s*\{"
        r"(?:[^{}]|\{[^{}]*\})*"          # 不允许出现未配对的 '{' 或 '}'
        r"\}\s*(?:__aligned\(\d+\)\s*)?;\n", s)
    if m:
        # 再确认这段确实是定义（包含 .tp / bpf_func 之类），不是别的块
        seg = m.group(0)
        if "tp" in seg or "bpf_func" in seg or "num_args" in seg:
            s = s[:m.start()] + "/* kernel-bpf: bpf_raw_event_map 定义在 linux/bpf.h */\n" + s[m.end():]
            wr(SC, s)
            print("  [ok] syscall.c: 删除 bpf_raw_event_map 定义")
        else:
            print("  [!!] 匹配到的块不像 bpf_raw_event_map，跳过")
    else:
        print("  [--] 未找到定义")


# ─────────────────────────────────────────────────────────────
# E. events/xdp.h
# ─────────────────────────────────────────────────────────────
def _secE():
    print("[E] events/xdp.h")
    TX = "include/trace/events/xdp.h"
    s = rd(TX)
    if s is None:
        print("  [--] 无 events/xdp.h")
        return
    changed = False

    # E1. 删除重复的 _bpf_dtab_netdev（保留第一份）
    defs = re.findall(r"struct _bpf_dtab_netdev \{.*?\n\};", s, re.S)
    if len(defs) > 1:
        for d in defs[1:]:
            s = s.replace(d, "", 1)
        changed = True
        print("  [ok] events/xdp.h: 删除 %d 个重复 _bpf_dtab_netdev" % (len(defs) - 1))

    # E2. ifindex 错误 —— TP_fast_assign 里 dev 可能是 net_device* 或已释放
    #     错误 'request for member ifindex in something not a structure'
    #     说明参数类型不是 net_device*
    #     最稳：用 __entry->ifindex = dev ? ((struct net_device *)dev)->ifindex : 0
    #     但先看是不是 TP_PROTO 里参数名不同
    m = re.search(r"TP_PROTO\(([^)]*)\)", s)
    if m:
        print("  [i] 首个 TP_PROTO: %s" % m.group(1)[:80])

    if changed:
        wr(TX, s)


# ─────────────────────────────────────────────────────────────
# F. sk_skb_cb 没有 data 成员
# ─────────────────────────────────────────────────────────────
def _secF():
    print("[F] sk_skb_cb.data")
    FH = "include/linux/filter.h"
    s = rd(FH)
    if s is None:
        print("  [--] 无 filter.h")
        return

    if "struct sk_skb_cb {" not in s:
        print("  [--] 无 sk_skb_cb 定义")
        return

    # 检查是否有 data 成员
    m = re.search(r"struct sk_skb_cb \{(.*?)\n\};", s, re.S)
    if m and "void *data" not in m.group(1) and "data;" not in m.group(1):
        # 补 data 成员（4.14 的 skb->cb 用它存 data/data_end）
        body = m.group(1).rstrip()
        s = s[:m.start(1)] + body + "\n\tvoid *data;\n\tvoid *data_end;" + s[m.end(1):]
        wr(FH, s)
        print("  [ok] filter.h: sk_skb_cb 加 data/data_end")
    else:
        print("  [--] 已有 data 或无定义")


# ─────────────────────────────────────────────────────────────
# G. net->bpf.links[] 指针
# ─────────────────────────────────────────────────────────────
def _secG():
    print("[G] net->bpf.links[] 指针访问")
    for f in ["kernel/bpf/net_namespace.c", "kernel/bpf/syscall.c",
              "kernel/bpf/cgroup.c", "net/core/filter.c"]:
        s = rd(f)
        if s is None:
            continue
        orig = s
        # links[type].x -> links[type]->x
        s = re.sub(r"(net->bpf\.links\[[^\]]+\])\.", r"\1->", s)
        s = re.sub(r"(net->bpf\.progs\[[^\]]+\])\.", r"\1->", s)
        s = re.sub(r"(net->bpf\.run_array\[[^\]]+\])\.", r"\1->", s)
        if s != orig:
            wr(f, s)
            print("  [ok] %s: links/progs 指针访问" % f)


# ─────────────────────────────────────────────────────────────
# H. rt6_info 没有 rt6i_lwtstate / rt6i_dev
# ─────────────────────────────────────────────────────────────
def _secH():
    print("[H] rt6_info 字段")
    FC = "net/core/filter.c"
    s = rd(FC)
    if s is None:
        return

    # 4.14 rt6_info: rt6i_dev, rt6i_idev 存在；但没有 rt6i_lwtstate
    # 4.14 的 lwtstate 在 dst->lwtstate
    subs = [
        ("f6i->rt6i_lwtstate", "((struct dst_entry *)f6i)->lwtstate"),
        ("f6i->rt6i_dev", "f6i->rt6i_dev"),
    ]
    changed = False
    if "f6i->rt6i_lwtstate" in s:
        s = s.replace("f6i->rt6i_lwtstate", "((struct dst_entry *)f6i)->lwtstate")
        changed = True
    # rt6i_dev 不存在 -> 用 rt6i_idev->dev
    if "f6i->rt6i_dev" in s:
        s = s.replace("f6i->rt6i_dev", "f6i->rt6i_idev->dev")
        changed = True
    if changed:
        wr(FC, s)
        print("  [ok] filter.c: rt6i_lwtstate/rt6i_dev 映射")


# ─────────────────────────────────────────────────────────────
# I. filter.c:5009 成员 data
# ─────────────────────────────────────────────────────────────
def _secI():
    print("[I] filter.c 成员 data")
    FC = "net/core/filter.c"
    s = rd(FC)
    if s is None:
        return
    # 5009 行附近：多半是 skb->cb 的某种访问
    lines = s.split("\n")
    if len(lines) > 5009:
        print("  [i] 5009 行: %s" % lines[5008][:100])
    print("  [--] 需要看具体代码")


# ─────────────────────────────────────────────────────────────
# J. 其它
# ─────────────────────────────────────────────────────────────
def _secJ():
    print("[J] 其它")
    # J1. compiler.h do/while（static_assert 还残留 BUILD_BUG_ON）
    BB = "include/linux/build_bug.h"
    b = rd(BB)
    if b:
        # 找所有 static_assert 定义，统一成 _Static_assert
        b2 = re.sub(
            r"#\s*define\s+static_assert\(([^)]*)\)[^\n]*\n(?:\s+[^\n]*\n)*?"
            r"\s*_?BUILD_BUG_ON[^\n]*\n",
            "# define static_assert(expr, ...) \\\n"
            "\t_Static_assert(expr, \"\" __VA_ARGS__)\n", b)
        if b2 != b:
            wr(BB, b2)
            print("  [ok] build_bug.h: static_assert 统一为 _Static_assert")

    # J2. devmap.c 多余逗号
    DM = "kernel/bpf/devmap.c"
    d = rd(DM)
    if d:
        d2 = re.sub(r"(hlist_for_each_entry_rcu\([^)]*?),\s*\)", r"\1)", d)
        if d2 != d:
            wr(DM, d2)
            print("  [ok] devmap.c: hlist 去多余逗号")

    # J3. xdp_do_generic_redirect（4.14: dev, skb, xdp_prog）
    DEV = "net/core/dev.c"
    dv = rd(DEV)
    if dv:
        dv2 = re.sub(
            r"xdp_do_generic_redirect\(([^,()]+),\s*([^,()]+),\s*([^,()]+),\s*([^)]+)\)",
            r"xdp_do_generic_redirect(\1, \2, \4)", dv)
        if dv2 != dv:
            wr(DEV, dv2)
            print("  [ok] dev.c: xdp_do_generic_redirect 4 -> 3 参")

    # J4. neigh_output（ip6_output.c 还有一处）
    for f in ["net/ipv6/ip6_output.c", "net/ipv4/ip_output.c"]:
        n = rd(f)
        if n:
            n2 = re.sub(r"neigh_output\(([^,()]+),\s*([^,()]+)\)",
                        r"neigh_output(\1, \2, false)", n)
            if n2 != n:
                wr(f, n2)
                print("  [ok] %s: neigh_output 补 skip_cache" % f)


SECTIONS = [
    ("A-netns_enum", _secA),
    ("B-trace_args", _secB),
    ("C-tcp_sig", _secC),
    ("D-raw_event", _secD),
    ("E-xdp_trace", _secE),
    ("F-sk_skb_cb", _secF),
    ("G-net_bpf", _secG),
    ("H-rt6", _secH),
    ("I-filter_data", _secI),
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
print("ci_fixes10: 完成")
