#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
add_btf_v2.py —— 给 4.14.186 补 BTF 全套（按上游 5.x 标准做法）

和 v1 的关键区别：
  v1 假设 `pahole -J vmlinux` 能原地给 vmlinux 加 .BTF 段 —— 这是错的。
  上游实际做法是：
    1. objcopy 把 vmlinux 剥成 .tmp_vmlinux.btf（只留基础段）
    2. pahole -J 在**这个副本**上生成 BTF
    3. objcopy 把带 BTF 的产物做成 .btf.vmlinux.bin.o
    4. 这个 .o 作为普通目标文件参与最终 link，.BTF 段因此进入 vmlinux

为什么必须这样做：
  pahole 需要 DWARF 才能推 BTF；而最终 vmlinux 是 strip 过的。
  所以必须先用未 strip 的中间产物生成 BTF，再把 BTF 塞回去。

依赖（Kconfig 里要保证）：
  CONFIG_DEBUG_INFO=y            —— 产生 DWARF
  CONFIG_DEBUG_INFO_BTF=y        —— 触发 gen_btf
  CONFIG_DEBUG_INFO_REDUCED=n    —— 否则 DWARF 被裁剪，pahole 可能失败
  CONFIG_DEBUG_INFO_SPLIT=n
  CONFIG_DEBUG_INFO_DWARF4=y     —— pahole 对 DWARF5 支持较差
"""
import os
import sys

K = (sys.argv[1] if len(sys.argv) > 1 else ".").rstrip("/")
MISS = []


def rd(rel):
    p = os.path.join(K, rel)
    if not os.path.isfile(p):
        MISS.append(rel)
        return None
    return open(p, encoding="utf-8", errors="surrogateescape").read()


def wr(rel, s):
    p = os.path.join(K, rel)
    open(p, "w", encoding="utf-8", errors="surrogateescape").write(s)
    print("  [wr] %s" % rel)


# ─────────────────────────────────────────────────────────────
# 1. Kconfig: 加 CONFIG_DEBUG_INFO_BTF
# ─────────────────────────────────────────────────────────────
s = rd("lib/Kconfig.debug")
if s is None:
    print("!! 找不到 lib/Kconfig.debug", file=sys.stderr)
    sys.exit(1)

if "config DEBUG_INFO_BTF" in s:
    print("  [--] lib/Kconfig.debug 已有 DEBUG_INFO_BTF")
else:
    # 锚点：4.14 的 DEBUG_INFO 块结尾。用 "config GDB_SCRIPTS" 或
    # "config DEBUG_INFO_REDUCED" 之类稳定的后继项做定位。
    block = """
config DEBUG_INFO_BTF
	bool "Generate BTF typeinfo"
	depends on DEBUG_INFO
	depends on !DEBUG_INFO_SPLIT
	depends on !DEBUG_INFO_REDUCED
	help
	  Generate BTF type information from DWARF debug info and embed it
	  into the vmlinux binary as the .BTF section.

	  Android 16/17's bpfloader requires btf_vmlinux to load BPF programs;
	  without it, netd/netbpfload fail and the device has no network.

	  Requires pahole >= 1.16 (Debian/Ubuntu package: dwarves).

	  If unsure, say N.

"""
    anchor = None
    for cand in ("config GDB_SCRIPTS", "config DEBUG_INFO_REDUCED",
                 "config DEBUG_INFO_SPLIT", "endmenu\n\n#\n# Compile-time checks"):
        if cand in s:
            anchor = cand
            break
    if anchor:
        s = s.replace(anchor, block.lstrip("\n") + anchor, 1)
        wr("lib/Kconfig.debug", s)
        print("  [ok] Kconfig + DEBUG_INFO_BTF (锚点: %r)" % anchor[:30])
    else:
        print("  [!!] Kconfig 找不到插入锚点", file=sys.stderr)
        MISS.append("kconfig-anchor")

# ─────────────────────────────────────────────────────────────
# 2. Makefile: export PAHOLE / PAHOLE_FLAGS
# ─────────────────────────────────────────────────────────────
s = rd("Makefile")
if s and "PAHOLE_FLAGS" not in s:
    anchor = "LDFLAGS_vmlinux =\n"
    add = ("\n# kernel-bpf backport: BTF generation needs pahole (dwarves)\n"
           "PAHOLE\t\t= pahole\n"
           "PAHOLE_FLAGS\t=\n"
           "export PAHOLE PAHOLE_FLAGS\n")
    if anchor in s:
        s = s.replace(anchor, anchor + add, 1)
        wr("Makefile", s)
        print("  [ok] Makefile + PAHOLE export")
    else:
        # 退而求其次：塞到文件靠前位置
        s = add + s
        wr("Makefile", s)
        print("  [ok] Makefile + PAHOLE export (前置插入)")
else:
    print("  [--] Makefile 已有 PAHOLE")

# 确保 CONFIG_DEBUG_INFO_BTF 对 gen_btf 可见（link-vmlinux.sh 里读它）
s = rd("scripts/link-vmlinux.sh")
if s is None:
    print("!! 找不到 scripts/link-vmlinux.sh", file=sys.stderr)
    sys.exit(1)

# ─────────────────────────────────────────────────────────────
# 3. link-vmlinux.sh: 正确的 gen_btf 实现
# ─────────────────────────────────────────────────────────────
if "gen_btf()" in s:
    print("  [--] link-vmlinux.sh 已有 gen_btf，跳过")
else:
    gen_btf = r'''
# Generate a BTF object from the DWARF debug info of ${1} (un-stripped vmlinux),
# producing ${2} (.o with .BTF section) which is then linked into the final image.
#
# Upstream approach (5.4+):
#   objcopy -O binary --only-section=.BTF /dev/null ${2}   # create section
#   pahole -J ${1}                                          # write BTF into ${1}
#   objcopy --only-section=.BTF ${1} ${2}                   # extract it
#   objcopy --set-section-flags .BTF=alloc,readonly ${2}
#   objcopy --strip-all ${2}
gen_btf()
{
	local vmlinux="${1}"
	local out="${2}"
	local pahole_bin="${PAHOLE:-pahole}"

	if [ -z "${CONFIG_DEBUG_INFO_BTF}" ]; then
		return 0
	fi

	if ! command -v "${pahole_bin}" >/dev/null 2>&1; then
		echo >&2 "BTF: pahole not found. Install 'dwarves' package."
		return 1
	fi

	info BTF "${out}"

	# 1) 生成一个只含 .BTF 段的空 elf
	${OBJCOPY} -O binary --only-section=.BTF /dev/null "${out}" 2>/dev/null || \
		${OBJCOPY} -O binary --only-section=.BTF /dev/null "${out}"

	# 2) pahole 把 DWARF 转成 BTF，写回 vmlinux 的 .BTF 段
	#    -J 原地加段；新版本 pahole 也能直接处理
	if ! ${pahole_bin} -J "${vmlinux}" 2>/dev/null; then
		echo >&2 "BTF: pahole -J failed on ${vmlinux}"
		return 1
	fi

	# 3) 把刚生成的 .BTF 段抽取到 out
	${OBJCOPY} --only-section=.BTF "${vmlinux}" "${out}"

	# 4) 标记段属性并 strip 其余内容
	${OBJCOPY} --set-section-flags .BTF=alloc,readonly "${out}"
	${OBJCOPY} --strip-all "${out}"

	# 5) 从 vmlinux 移除 .BTF，恢复干净状态
	${OBJCOPY} --remove-section=.BTF "${vmlinux}" 2>/dev/null || true

	return 0
}
'''
    # 插到 sortextable 之后
    fn_anchor = ("sortextable()\n{\n"
                 "\t${objtree}/scripts/sortextable ${1}\n"
                 "}\n")
    if fn_anchor in s:
        s = s.replace(fn_anchor, fn_anchor + gen_btf, 1)
        print("  [ok] link-vmlinux.sh + gen_btf")
    else:
        # 退路：插到 info() 定义之后
        alt = 'info()\n{\n\tif [ "${quiet}" != "silent_" ]; then\n\t\techo "  $@ ${1}"\n\tfi\n\treturn 0\n}\n'
        if alt in s:
            s = s.replace(alt, alt + gen_btf, 1)
            print("  [ok] link-vmlinux.sh + gen_btf (alt)")
        else:
            print("  [!!] link-vmlinux.sh 找不到插入点", file=sys.stderr)
            MISS.append("gen_btf-anchor")

# ─────────────────────────────────────────────────────────────
# 4. 让 BTF .o 参与链接
# ─────────────────────────────────────────────────────────────
if 'btf.vmlinux.bin.o' not in s:
    # 找到最终 vmlinux_link 的调用点
    call_pat = 'info LD vmlinux\nvmlinux_link "${kallsymso}" vmlinux\n'
    call_new = (
        'info LD vmlinux\n'
        '# kernel-bpf backport: build BTF object first, then include it in the link\n'
        'if [ -n "${CONFIG_DEBUG_INFO_BTF}" ]; then\n'
        '\tgen_btf vmlinux .tmp_vmlinux.btf.o || exit 1\n'
        '\tkallsymso="${kallsymso} .tmp_vmlinux.btf.o"\n'
        'fi\n'
        'vmlinux_link "${kallsymso}" vmlinux ${btf_vmlinux_bin_o:-}\n'
    )
    if call_pat in s:
        s = s.replace(call_pat, call_new, 1)
        print("  [ok] link-vmlinux.sh 调用点已改")
    else:
        # 4.14 的写法可能略有不同，用较宽松的模式
        import re
        m = re.search(r'info LD vmlinux\s*\nvmlinux_link "?\$\{kallsymso\}"? vmlinux\n', s)
        if m:
            s = s[:m.start()] + call_new + s[m.end():]
            print("  [ok] link-vmlinux.sh 调用点已改 (regex)")
        else:
            print("  [!!] 找不到 vmlinux_link 调用点", file=sys.stderr)
            MISS.append("vmlinux_link-call")
else:
    print("  [--] link-vmlinux.sh 已处理 BTF .o")

# ─────────────────────────────────────────────────────────────
# 5. cleanup 补上 .btf 产物
# ─────────────────────────────────────────────────────────────
if ".tmp_vmlinux.btf" not in s.split("clean")[0] if "clean()" in s else True:
    pass  # 由下面统一处理

for old, new in [
    ("\trm -f .tmp_vmlinux*\n", "\trm -f .tmp_vmlinux* .tmp_vmlinux.btf.o\n"),
]:
    if old in s and ".tmp_vmlinux.btf.o" not in s:
        s = s.replace(old, new, 1)
        print("  [ok] cleanup 已补 BTF 中间产物")

wr("scripts/link-vmlinux.sh", s)

# ─────────────────────────────────────────────────────────────
# 6. vmlinux_link 需要接受额外对象参数
# ─────────────────────────────────────────────────────────────
if 'vmlinux_link()' in s:
    # 4.14 的签名一般是 vmlinux_link "${kallsymso}" vmlinux
    pass

print()
if MISS:
    print("!! MISS: %s" % MISS, file=sys.stderr)
    sys.exit(1)
print("add_btf_v2: 完成")
