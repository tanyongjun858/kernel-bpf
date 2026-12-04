#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
kernel-bpf (MiCode 4.14.186) 编译失败修复
=========================================

背景
----
build.yml 流程 = MiCode/Xiaomi_Kernel_OpenSource @ cezanne-r-oss (4.14.186)
              + 81 个 mt6768-bpf 补丁（从 4.14.357 树提取）
              + clone3 / erofs / fake uname

补丁 100% apply 成功，但**编译失败**：补丁来自更晚的树，混进了 5.x API。
本脚本把这些写法降级回 4.14 的等价实现。

用法
----
放在 scripts/ci_fixes.py，在 build.sh 里 backport_bpf.sh 之后调用：

    python3 "$SCRIPTS_DIR/ci_fixes.py" "$KERNEL_DIR"

幂等，重复执行不会出错。
"""
import os
import re
import sys

K = (sys.argv[1] if len(sys.argv) > 1 else ".").rstrip("/")
changed = []


def patch(rel, rules):
    p = os.path.join(K, rel)
    if not os.path.isfile(p):
        print("[skip] %s 不存在" % rel)
        return
    s = open(p, encoding="utf-8", errors="surrogateescape").read()
    o = s
    for name, old, new in rules:
        if old in s:
            s = s.replace(old, new)
            print("  [ok] %-40s %s" % (name, rel))
    if s != o:
        open(p, "w", encoding="utf-8", errors="surrogateescape").write(s)
        if rel not in changed:
            changed.append(rel)


# ==========================================================================
# 1) kernel/bpf/core.c
# ==========================================================================
patch("kernel/bpf/core.c", [
    # ---- __vmalloc: 5.x 两参 -> 4.14 三参（多 pgprot_t）----
    #   error: too few arguments to function '__vmalloc'
    ("__vmalloc 补 prot（alloc/realloc）",
     "__vmalloc(size, gfp_flags)",
     "__vmalloc(size, gfp_flags, PAGE_KERNEL)"),
    ("__vmalloc 补 prot（clone）",
     "__vmalloc(fp_other->pages * PAGE_SIZE, gfp_flags)",
     "__vmalloc(fp_other->pages * PAGE_SIZE, gfp_flags, PAGE_KERNEL)"),

    # ---- SHA 宏: 4.14 的 linux/cryptohash.h 只有 SHA_* ----
    #   error: 'SHA1_BLOCK_SIZE' / 'SHA1_DIGEST_WORDS' / 'SHA1_WORKSPACE_WORDS'
    ("SHA1_WORKSPACE_WORDS -> SHA_WORKSPACE_WORDS",
     "SHA1_WORKSPACE_WORDS", "SHA_WORKSPACE_WORDS"),
    ("SHA1_DIGEST_WORDS -> SHA_DIGEST_WORDS",
     "SHA1_DIGEST_WORDS", "SHA_DIGEST_WORDS"),
    ("SHA1_DIGEST_SIZE -> SHA_DIGEST_WORDS * 4",
     "SHA1_DIGEST_SIZE", "SHA_DIGEST_WORDS * 4"),
    ("SHA1_BLOCK_SIZE -> SHA_MESSAGE_BYTES",
     "SHA1_BLOCK_SIZE", "SHA_MESSAGE_BYTES"),

    # ---- 函数名: 4.14 lib/sha1.c 是 sha_init()/sha_transform() ----
    ("sha1_init -> sha_init",
     "sha1_init(digest)", "sha_init(digest)"),
    ("sha1_transform -> sha_transform",
     "sha1_transform(digest, todo, ws)", "sha_transform(digest, todo, ws)"),

    # ---- xdp_bulk_tx tracepoint: 4.14 没有 ----
    #   error: '__tracepoint_xdp_bulk_tx' undeclared
    ("删除 xdp_bulk_tx export",
     "EXPORT_TRACEPOINT_SYMBOL_GPL(xdp_bulk_tx);\n",
     "/* 4.14: xdp_bulk_tx tracepoint 不存在，去掉 export */\n"),

    # ---- ksym: 5.x 用 struct bpf_ksym 内嵌 ----
    #   error: 'struct bpf_prog_aux' has no member named 'ksym_lnode'/'ksym_tnode'
    ("INIT_LIST_HEAD_RCU(ksym_lnode)",
     "INIT_LIST_HEAD_RCU(&fp->aux->ksym_lnode);",
     "INIT_LIST_HEAD_RCU(&fp->aux->ksym.lnode);"),
    ("container_of(aux, ksym_tnode)",
     "container_of(n, struct bpf_prog_aux, ksym_tnode)",
     "container_of(container_of(n, struct bpf_ksym, tnode),\n"
     "\t\t\t   struct bpf_prog_aux, ksym)"),
    ("container_of(ksym_tnode)->prog",
     "container_of(n, struct bpf_ksym, tnode)->prog :",
     "container_of(container_of(n, struct bpf_ksym, tnode),\n"
     "\t\t\t    struct bpf_prog_aux, ksym)->prog :"),
    ("list_for_each_entry_rcu(ksym_lnode)",
     "list_for_each_entry_rcu(aux, &bpf_kallsyms, ksym_lnode)",
     "list_for_each_entry_rcu(aux, &bpf_kallsyms, ksym.lnode)"),
    ("aux->ksym_lnode", "aux->ksym_lnode", "aux->ksym.lnode"),
    ("aux->ksym_tnode", "aux->ksym_tnode", "aux->ksym.tnode"),
    ("fp->aux->ksym_lnode", "fp->aux->ksym_lnode", "fp->aux->ksym.lnode"),

    # ---- bpf_jit_blinding_enabled: 4.14 无参，5.x 要 prog ----
    ("bpf_jit_blinding_enabled(prog)",
     "if (!bpf_jit_blinding_enabled())",
     "if (!bpf_jit_blinding_enabled(prog))"),

    # ---- prog array owner: 5.x 移到 array->aux->owner ----
    ("owner_prog_type -> aux->owner.type",
     "array->owner_prog_type", "array->aux->owner.type"),
    ("owner_jited -> aux->owner.jited",
     "array->owner_jited", "array->aux->owner.jited"),
])

# ---- bpf_prog_array: progs[] -> items[].prog ----
p = os.path.join(K, "kernel/bpf/core.c")
if os.path.isfile(p):
    s = open(p, encoding="utf-8", errors="surrogateescape").read()
    o = s

    s = s.replace("struct bpf_prog **prog = progs->progs;",
                  "struct bpf_prog_array_item *prog = progs->items;")
    s = s.replace("struct bpf_prog **existing_prog;",
                  "struct bpf_prog_array_item *existing_prog;")
    s = s.replace("existing_prog = old_array->progs;",
                  "existing_prog = old_array->items;")

    s = s.replace("for (; *prog; prog++)\n\t\tif (*prog == old_prog) {\n"
                  "\t\t\tWRITE_ONCE(*prog, &dummy_bpf_prog.prog);",
                  "for (; prog->prog; prog++)\n\t\tif (prog->prog == old_prog) {\n"
                  "\t\t\tWRITE_ONCE(prog->prog, &dummy_bpf_prog.prog);")
    s = s.replace("for (; *existing_prog; existing_prog++) {\n"
                  "\t\t\tif (*existing_prog != exclude_prog &&\n"
                  "\t\t\t    *existing_prog != &dummy_bpf_prog.prog)\n"
                  "\t\t\t\tcarry_prog_cnt++;\n"
                  "\t\t\tif (*existing_prog == include_prog)",
                  "for (; existing_prog->prog; existing_prog++) {\n"
                  "\t\t\tif (existing_prog->prog != exclude_prog &&\n"
                  "\t\t\t    existing_prog->prog != &dummy_bpf_prog.prog)\n"
                  "\t\t\t\tcarry_prog_cnt++;\n"
                  "\t\t\tif (existing_prog->prog == include_prog)")
    s = s.replace("for (; *existing_prog; existing_prog++)\n"
                  "\t\t\tif (*existing_prog != exclude_prog &&\n"
                  "\t\t\t    *existing_prog != &dummy_bpf_prog.prog)\n"
                  "\t\t\t\tarray->items[new_prog_idx++].prog = *existing_prog;",
                  "for (; existing_prog->prog; existing_prog++)\n"
                  "\t\t\tif (existing_prog->prog != exclude_prog &&\n"
                  "\t\t\t    existing_prog->prog != &dummy_bpf_prog.prog)\n"
                  "\t\t\t\tarray->items[new_prog_idx++].prog = existing_prog->prog;")

    s = re.sub(r"\barray->progs\[([^\]]+)\]\s*=",
               r"array->items[\1].prog =", s)
    s = re.sub(r"\bnew_array\)->progs\[([^\]]+)\]",
               r"new_array)->items[\1].prog", s)

    if s != o:
        open(p, "w", encoding="utf-8", errors="surrogateescape").write(s)
        print("  [ok] %-40s %s" % ("bpf_prog_array ->progs[] -> items[].prog",
                                   "kernel/bpf/core.c"))
        if "kernel/bpf/core.c" not in changed:
            changed.append("kernel/bpf/core.c")

# ---- 补 include <linux/cryptohash.h> ----
p = os.path.join(K, "kernel/bpf/core.c")
if os.path.isfile(p):
    s = open(p, encoding="utf-8", errors="surrogateescape").read()
    if "cryptohash.h" not in s:
        anchor = "#include <linux/vmalloc.h>"
        if anchor in s:
            s = s.replace(anchor, anchor + "\n#include <linux/cryptohash.h>", 1)
            open(p, "w", encoding="utf-8", errors="surrogateescape").write(s)
            print("  [ok] %-40s %s" % ("+ include <linux/cryptohash.h>",
                                       "kernel/bpf/core.c"))

# ==========================================================================
# 2) kernel/events/core.c —— bpf_prog_inc 4.14 返回 void
#    error: void value not ignored as it ought to be
# ==========================================================================
patch("kernel/events/core.c", [
    ("bpf_prog_inc 返回值",
     "struct bpf_prog *prog = bpf_prog_inc(parent_event->prog);",
     "struct bpf_prog *prog = parent_event->prog;\n\t\t\tbpf_prog_inc(prog);"),
])

# ==========================================================================
# 3) cgroup：头文件原型 vs .c 定义签名不一致
#    error: conflicting types for 'cgroup_bpf_attach'
#           too few arguments to function '__cgroup_bpf_attach'
# ==========================================================================
patch("include/linux/bpf-cgroup.h", [
    ("cgroup_bpf_detach 原型加 link/flags",
     "int cgroup_bpf_detach(struct cgroup *cgrp, struct bpf_prog *prog,\n"
     "\t\t      enum bpf_attach_type type);",
     "int cgroup_bpf_detach(struct cgroup *cgrp, struct bpf_prog *prog,\n"
     "\t\t      struct bpf_cgroup_link *link, enum bpf_attach_type type,\n"
     "\t\t      u32 flags);"),
])

patch("kernel/cgroup/cgroup.c", [
    ("cgroup_bpf_attach 定义改新签名",
     "int cgroup_bpf_attach(struct cgroup *cgrp, struct bpf_prog *prog,\n"
     "\t\t      enum bpf_attach_type type, u32 flags)",
     "int cgroup_bpf_attach(struct cgroup *cgrp, struct bpf_prog *prog,\n"
     "\t\t      struct bpf_prog *replace_prog, struct bpf_cgroup_link *link,\n"
     "\t\t      enum bpf_attach_type type, u32 flags)"),
    ("cgroup_bpf_detach 定义改新签名",
     "int cgroup_bpf_detach(struct cgroup *cgrp, struct bpf_prog *prog,\n"
     "\t\t      enum bpf_attach_type type, u32 flags)",
     "int cgroup_bpf_detach(struct cgroup *cgrp, struct bpf_prog *prog,\n"
     "\t\t      struct bpf_cgroup_link *link, enum bpf_attach_type type,\n"
     "\t\t      u32 flags)"),
    ("__cgroup_bpf_attach 调用补参",
     "ret = __cgroup_bpf_attach(cgrp, prog, type, flags);",
     "ret = __cgroup_bpf_attach(cgrp, prog, replace_prog, link, type, flags);"),
    ("__cgroup_bpf_detach 调用补参",
     "ret = __cgroup_bpf_detach(cgrp, prog, type, flags);",
     "ret = __cgroup_bpf_detach(cgrp, prog, link, type);"),
])

# ==========================================================================
# 4) include/linux/syscalls.h —— clone3 补丁改了 sys_ftruncate 类型
#    error: conflicting types for 'sys_ftruncate'
# ==========================================================================
patch("include/linux/syscalls.h", [
    ("sys_ftruncate 参数类型",
     "asmlinkage long sys_ftruncate(unsigned int fd, off_t length);",
     "asmlinkage long sys_ftruncate(unsigned int fd, unsigned long length);"),
])

print()
print("=" * 62)
print("修复完成，共修改 %d 个文件:" % len(changed))
for f in changed:
    print("   " + f)
print("=" * 62)
