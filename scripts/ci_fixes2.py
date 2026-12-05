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
    """单节异常不得中断其余节（第 6 轮教训）。"""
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
    # 8. 补 asm-generic/error-injection.h
    #    补丁带了 include/linux/error-injection.h，但它依赖的
    #    include/asm-generic/error-injection.h 没跟来（4.14 树里完全没有
    #    error injection 机制，那是 4.16+ 才有的）。
    #    verifier.c 调用了 within_error_injection_list()，所以必须补上。
    # ─────────────────────────────────────────────────────────────

def _sec5():
    print("[8] asm-generic/error-injection.h")
    EI_PATH = "include/asm-generic/error-injection.h"
    ei = os.path.join(K, EI_PATH)
    if os.path.isfile(ei):
        print("  [--] 已存在")
    else:
        d = os.path.dirname(ei)
        if not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        content = """/* SPDX-License-Identifier: GPL-2.0 */
    #ifndef _ASM_GENERIC_ERROR_INJECTION_H
    #define _ASM_GENERIC_ERROR_INJECTION_H

    /*
     * Error injection types (see include/linux/error-injection.h).
     * Ported from upstream 4.16+ for the 4.14 BPF backport.
     */
    enum {
    \tEI_ETYPE_NONE,\t\t/* Dummy value for undecorated functions */
    \tEI_ETYPE_NULL,\t\t/* Function returns NULL on error */
    \tEI_ETYPE_ERRNO,\t\t/* Function returns -ERRNO on error */
    \tEI_ETYPE_ERRNO_NULL,\t/* Function returns -ERRNO or NULL */
    \tEI_ETYPE_TRUE,\t\t/* Function returns true on error */
    };

    #endif /* _ASM_GENERIC_ERROR_INJECTION_H */
    """
        with open(ei, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        CHANGED.append(EI_PATH)
        print("  [ok] 已创建 %s" % EI_PATH)

    # ─────────────────────────────────────────────────────────────
    # 9. tnum 5.x API 补齐
    #    补丁的 verifier.c 用到了 5.x 的 tnum_subreg/clear_subreg/const_subreg/
    #    subreg_is_const/arshift，但 4.14 的 tnum.h/tnum.c 里完全没有 -> 编译器
    #    按隐式 int 处理，报 "incompatible types / invalid initializer"。
    #    verifier.c 还会用 U32_MIN，也要补。
    # ─────────────────────────────────────────────────────────────

def _sec6():
    import re
    print("[9] tnum 5.x API + U32_MIN")

    TH = "include/linux/tnum.h"
    s_h = rd(TH)
    if s_h is None:
        print("  !! 找不到 %s" % TH, file=sys.stderr)
        MISS.append(TH)
    else:
        need = []
        if not re.search(r"\btnum_subreg\s*\(struct tnum", s_h):
            need.append("subreg")
        if not re.search(r"\btnum_clear_subreg\s*\(", s_h):
            need.append("clear_subreg")
        if not re.search(r"\btnum_const_subreg\s*\(", s_h):
            need.append("const_subreg")
        if not re.search(r"\btnum_subreg_is_const\s*\(", s_h):
            need.append("subreg_is_const")
        if not re.search(r"\btnum_arshift\s*\(", s_h):
            need.append("arshift")

        if need:
            decls = []
            if "subreg" in need:
                decls.append("/* Extract the tnum of the low 32 bits of a tnum. */\n"
                             "struct tnum tnum_subreg(struct tnum a);\n"
                             "/* Return @a with the low 32 bits cleared. */\n"
                             "struct tnum tnum_clear_subreg(struct tnum a);\n"
                             "/* Return a tnum for the low 32 bits where @value is known. */\n"
                             "struct tnum tnum_const_subreg(struct tnum a, u32 value);\n"
                             "/* True if the low 32 bits of @a are a known constant. */\n"
                             "static inline bool tnum_subreg_is_const(struct tnum a)\n"
                             "{\n\treturn (a.value & 0xffffffffULL) == 0 ||\n"
                             "\t       (a.mask & 0xffffffffULL) == 0xffffffffULL;\n"
                             "}\n")
            if "arshift" in need:
                decls.append("/* Arithmetic shift right by a fixed shift. */\n"
                             "struct tnum tnum_arshift(struct tnum a, u8 shift, u8 insn_bitness);\n")

            block = ("\n/* ── kernel-bpf backport (5.x tnum API) ─────────────────── */\n"
                     + "".join(decls) +
                     "/* ──────────────────────────────────────────────────── */\n")

            # 插到 tnum_cast 声明之后
            anchor_h = "struct tnum tnum_cast(struct tnum a, u8 size);"
            if anchor_h in s_h:
                s_h = s_h.replace(anchor_h, anchor_h + "\n" + block, 1)
                wr(TH, s_h)
                print("  [ok] tnum.h: 补声明 %s" % ",".join(need))
            else:
                s_h = s_h.rstrip() + "\n" + block
                wr(TH, s_h)
                print("  [ok] tnum.h: 补声明(尾部) %s" % ",".join(need))
        else:
            print("  [--] tnum.h 已完整")

    # TNUM 宏（tnum_arshift 的实现在 tnum.c 里会用到，必须先补）
    s_h2 = rd(TH)
    if s_h2 and "#define TNUM(" not in s_h2:
        s_h2 = s_h2.replace("struct tnum {",
                            "#define TNUM(_v, _m) ((struct tnum){ .value = (_v), .mask = (_m) })\n\nstruct tnum {", 1)
        wr(TH, s_h2)
        print("  [ok] tnum.h: 补 TNUM() 宏")

    # tnum.c 实现
    TC = "kernel/bpf/tnum.c"
    s_c = rd(TC)
    if s_c is None:
        print("  !! 找不到 %s" % TC, file=sys.stderr)
        MISS.append(TC)
    else:
        impls = ""
        if "tnum_subreg(struct tnum a)" not in s_c:
            impls += """
    struct tnum tnum_subreg(struct tnum a)
    {
    	return tnum_cast(a, 4);
    }

    struct tnum tnum_clear_subreg(struct tnum a)
    {
    	return tnum_lshift(tnum_rshift(a, 32), 32);
    }

    struct tnum tnum_const_subreg(struct tnum a, u32 value)
    {
    	return tnum_or(tnum_clear_subreg(a), tnum_const(value));
    }
    """
        if not re.search(r"\btnum_arshift\s*\(", s_c):
            impls += """
    /* Arithmetic shift right by @shift bits.
     * @insn_bitness is 32 or 64 and selects the sign bit position. */
    struct tnum tnum_arshift(struct tnum a, u8 shift, u8 insn_bitness)
    {
    	u64 res_value, res_mask, sign_bit, fill;

    	if (shift >= insn_bitness)
    		return tnum_unknown;
    	if (insn_bitness == 32)
    		sign_bit = ((a.value | a.mask) >> 31) & 1;
    	else
    		sign_bit = ((a.value | a.mask) >> 63) & 1;
    	fill = ~((1ULL << shift) - 1);
    	if (sign_bit) {
    		res_value = a.value >> shift;
    		res_mask = (a.mask >> shift) | fill;
    	} else {
    		res_value = a.value >> shift;
    		res_mask = a.mask >> shift;
    	}
    	if (insn_bitness == 32) {
    		res_value &= 0xffffffffULL;
    		res_mask &= 0xffffffffULL;
    	}
    	return TNUM(res_value, res_mask);
    }
    """
        if impls:
            s_c = s_c.rstrip() + "\n" + impls
            wr(TC, s_c)
            print("  [ok] tnum.c: 补实现")

    # U32_MIN
    K32 = "include/uapi/linux/const.h"
    s32 = rd(K32)
    if s32 is not None and "U32_MIN" not in s32:
        # 4.14 的 const.h 可能没有 U32_MIN；补到 kernel.h 更稳
        KH = "include/linux/kernel.h"
        skh = rd(KH)
        if skh and "U32_MIN" not in skh:
            marker = "#define U32_MAX"
            if marker in skh:
                skh = skh.replace(marker, "#define U32_MIN\t\t((u32)0)\n" + marker, 1)
                wr(KH, skh)
                print("  [ok] kernel.h: 补 U32_MIN")
            else:
                print("  !! kernel.h 找不到 U32_MAX 锚点", file=sys.stderr)
                MISS.append("U32_MAX-anchor")
        else:
            print("  [--] kernel.h 已有 U32_MIN")
    else:
        print("  [--] U32_MIN 已存在")

    # ─────────────────────────────────────────────────────────────
    # 10. kernel/bpf/preload/bpf_preload.h
    #     补丁的 preload 目录是未展开的 gitlink 占位"文件"，头文件缺失。
    #     4.14 没有 linux/usermode_driver.h / struct umd_info，故给最小自包含版本。
    # ─────────────────────────────────────────────────────────────

def _sec7():
    print("[10] kernel/bpf/preload/bpf_preload.h")
    PRE_DIR = os.path.join(K, "kernel/bpf/preload")
    PRE_HDR = os.path.join(PRE_DIR, "bpf_preload.h")

    # 占位文件必须先删掉，否则 makedirs 抛 FileExistsError 会干掉整个脚本
    if os.path.exists(PRE_DIR) and not os.path.isdir(PRE_DIR):
        print("  [fix] kernel/bpf/preload 是占位文件，删除")
        os.remove(PRE_DIR)

    if os.path.isfile(PRE_HDR):
        print("  [--] 已存在")
    else:
        os.makedirs(PRE_DIR, exist_ok=True)
        content = """/* SPDX-License-Identifier: GPL-2.0 */
    /*
     * kernel-bpf backport: minimal bpf_preload interface for 4.14.
     * Android does not enable CONFIG_BPF_PRELOAD; only the symbols that
     * inode.c references are provided here.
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

    struct bpf_preload_umd_info {
    \tint\ttgid;
    };

    struct bpf_preload_ops {
    \tint (*preload)(struct bpf_preload_info *objs);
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
        print("  [ok] 已创建 bpf_preload.h")

    # ─────────────────────────────────────────────────────────────
    # 11. inode.c: populate_bpffs() 空实现
    #     原实现调用 bpf_link_by_id()/bpf_iter_link_pin_kernel()（5.7+ 才有）。
    # ─────────────────────────────────────────────────────────────

def _sec8():
    print("[11] inode.c: populate_bpffs 空实现")
    INODE = "kernel/bpf/inode.c"
    s_i = rd(INODE)
    if s_i is None:
        print("  !! 找不到 %s" % INODE, file=sys.stderr)
        MISS.append(INODE)
    elif "BPF_PRELOAD 在 4.14 上不启用" in s_i:
        print("  [--] 已处理")
    else:
        import re as _re2
        start_m = _re2.search(r"static int populate_bpffs\(struct dentry \*parent\)\s*\n?\{", s_i)
        if start_m:
            i = start_m.end() - 1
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
                stub = ("static int populate_bpffs(struct dentry *parent)\n"
                        "{\n"
                        "\t/* kernel-bpf backport: BPF_PRELOAD 在 4.14 上不启用。\n"
                        "\t * 原实现依赖 5.7+ 的 bpf_link_by_id / bpf_iter_link_pin_kernel。\n"
                        "\t * 唯一调用点 fill_super 忽略返回值。\n"
                        "\t */\n"
                        "\treturn 0;\n"
                        "}")
                s_i = s_i[:start_m.start()] + stub + s_i[end:]
                wr(INODE, s_i)
                print("  [ok] inode.c: populate_bpffs -> 空实现")
            else:
                print("  !! 括号配对失败", file=sys.stderr)
                MISS.append("populate_bpffs-end")
        else:
            print("  !! 找不到 populate_bpffs", file=sys.stderr)
            MISS.append("populate_bpffs")

# ── 逐节执行 ──

def _sec9():
    print("[12] inode.c: .free_inode -> .destroy_inode")
    s_i = rd("kernel/bpf/inode.c")
    if s_i is None:
        print("  !! 找不到 %s" % "kernel/bpf/inode.c", file=sys.stderr)
        MISS.append("kernel/bpf/inode.c")
    elif ".destroy_inode\t= bpf_free_inode" in s_i or ".destroy_inode = bpf_free_inode" in s_i:
        print("  [--] 已是 destroy_inode")
    elif ".free_inode" in s_i:
        s_i = s_i.replace(".free_inode\t= bpf_free_inode,", ".destroy_inode\t= bpf_free_inode,")
        s_i = s_i.replace(".free_inode = bpf_free_inode,", ".destroy_inode = bpf_free_inode,")
        s_i = s_i.replace(".free_inode\t= bpf_free_inode", ".destroy_inode\t= bpf_free_inode")
        wr("kernel/bpf/inode.c", s_i)
        print("  [ok] inode.c: .free_inode -> .destroy_inode")
    else:
        print("  [--] 无 free_inode 引用")

def _sec10():
    """helpers.c: atomic_cond_read_relaxed 在 4.14 不存在"""
    print("[13] helpers.c: atomic_cond_read_relaxed")
    HELPER = "kernel/bpf/helpers.c"
    s_h = rd(HELPER)
    if s_h is None:
        print("  [--] 无 helpers.c")
        return
    if "atomic_cond_read_relaxed" not in s_h:
        print("  [--] 已处理")
        return
    # 4.14 没有 atomic_cond_read_* 系列宏（5.x 才有，VAL 是其内部变量）。
    # 等价语义：自旋等待 atomic_read(l) == 0。
    old = ("\tdo {\n"
           "\t\tatomic_cond_read_relaxed(l, !VAL);\n"
           "\t} while (atomic_xchg(l, 1));")
    new = ("\twhile (atomic_read(l) != 0)\n"
           "\t\tcpu_relax();\n"
           "\twhile (atomic_xchg(l, 1)) {\n"
           "\t\twhile (atomic_read(l) != 0)\n"
           "\t\t\tcpu_relax();\n"
           "\t}")
    if old in s_h:
        s_h = s_h.replace(old, new, 1)
        wr(HELPER, s_h)
        print("  [ok] helpers.c: 换成 atomic_read 自旋等待")
    else:
        # 退路：全局替换该调用
        s_h2 = s_h.replace("atomic_cond_read_relaxed(l, !VAL)",
                           "({\n\t\tint __v;\n\t\twhile ((__v = atomic_read(l)) != 0)\n"
                           "\t\t\tcpu_relax();\n\t\t__v;\n\t})")
        if s_h2 != s_h:
            wr(HELPER, s_h2)
            print("  [ok] helpers.c: 替换(退路)")
        else:
            print("  !! 找不到锚点", file=sys.stderr)
            MISS.append("atomic_cond_read")



_section('sec1', _sec1)
_section('sec2', _sec2)
_section('sec3', _sec3)
_section('sec4', _sec4)
_section('sec5', _sec5)
_section('sec6', _sec6)
_section('sec7', _sec7)
_section('sec8', _sec8)
_section('sec9', _sec9)

def _sec11():
    """arraymap.c: perf_event_read_local 4.14 只有 2 参"""
    print("[14] arraymap.c: perf_event_read_local 参数")
    AM = "kernel/bpf/arraymap.c"
    s_a = rd(AM)
    if s_a is None:
        print("  [--] 无 arraymap.c")
        return
    old = "perf_event_read_local(event, &value, NULL, NULL)"
    new = "perf_event_read_local(event, &value)"
    if old not in s_a:
        print("  [--] 已处理")
        return
    s_a = s_a.replace(old, new)
    wr(AM, s_a)
    print("  [ok] arraymap.c: 4 参 -> 2 参")


_section('sec10', _sec10)
_section('sec11', _sec11)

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
