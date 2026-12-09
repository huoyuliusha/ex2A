#!/usr/bin/env bash
# 编译实验 2A 的 6 道题 (32 位 x86), 以及 CTF-wiki 高级 ROP (SROP) 的例题 smallest (64 位, 见文件末尾)。
#
# 防护配置与课件里 checksec 的结果保持一致:
#   Partial RELRO / Stack: No canary found / NX: enabled / PIE: No PIE (0x8048000)
#   ret2shellcode 例外: 关闭 NX (NX disabled, Has RWX segments)
#
# 依赖: gcc-multilib (32 位编译链) 和 binutils (as / ld / strip, 装 gcc 时一起装上), 见 setup.sh
set -euo pipefail
cd "$(dirname "$0")"

# -m32                   生成 32 位程序 (课件里是 i386-32-little)
# -std=gnu89              新版 glibc 头文件默认不再声明 gets, 旧 C 标准模式下才声明
# -O0                    不优化, 栈布局与课件/IDA 反编译结果一致
# -fno-pie -no-pie        关闭 PIE, 代码/数据段固定加载在 0x8048000, 用绝对地址访问全局变量
# -fno-stack-protector   关闭 Stack Canary
# -maccumulate-outgoing-args  经典栈帧: 返回地址紧跟在保存的 ebp 之上 (leave; ret 就是用它), 即课件的 offset = ebp - s + 4;
#                            (较新 gcc 默认边压参数边重对齐栈, 真正的返回地址在 ebp+8, 还依赖栈上保存的 ecx)
# -z lazy                 延迟绑定 => Partial RELRO (GOT 可写)
CFLAGS=(-m32 -std=gnu89 -O0 -fno-pie -fno-stack-protector -maccumulate-outgoing-args -no-pie -z lazy -Wno-deprecated-declarations)

build() {    # build <源文件> <输出文件> [额外编译/链接选项...]
    local src=$1 out=$2
    shift 2
    gcc "${CFLAGS[@]}" "$@" "$src" -o "$out"
    echo "[+] built $out"
}

make_data_exec() {    # make_data_exec <ELF32 文件>: 把可加载段里可写的那一段 (数据段) 改成可执行
    python3 - "$1" <<'PY'
import struct, sys

path = sys.argv[1]
elf = bytearray(open(path, 'rb').read())
assert elf[4] == 1, 'expect an ELF32 file'
phoff = struct.unpack_from('<I', elf, 0x1c)[0]
phentsize, phnum = struct.unpack_from('<HH', elf, 0x2a)
PT_LOAD, PF_X, PF_W = 1, 1, 2
for i in range(phnum):
    off = phoff + i * phentsize
    p_type = struct.unpack_from('<I', elf, off)[0]
    p_flags = struct.unpack_from('<I', elf, off + 24)[0]
    if p_type == PT_LOAD and p_flags & PF_W and not p_flags & PF_X:
        struct.pack_into('<I', elf, off + 24, p_flags | PF_X)
        print('    PT_LOAD[%d] 权限 RW -> RWX (数据段可执行)' % i)
open(path, 'wb').write(elf)
PY
}

build ret2text/ret2text.c           ret2text/ret2text

# ret2shellcode 需要一块"可写又可执行"的内存。老内核上 -z execstack 会让整个进程 (含 .data/.bss) 变成 RWX,
# 新内核只把栈设为可执行, 所以再把数据段那个 PT_LOAD 的权限改成 RWX。
build ret2shellcode/ret2shellcode.c ret2shellcode/ret2shellcode -z execstack
make_data_exec ret2shellcode/ret2shellcode

build ret2syscall/ret2syscall.c     ret2syscall/ret2syscall     -static        # 静态链接, 才有足够的 gadget
build ret2libc1/ret2libc1.c         ret2libc1/ret2libc1
build ret2libc2/ret2libc2.c         ret2libc2/ret2libc2
build ret2libc3/ret2libc3.c         ret2libc3/ret2libc3

# ---- CTF-wiki 高级 ROP (SROP) 的例题 smallest: 64 位, 不链接 libc, 入口 _start 就是全部代码 ----
# 题目按 wiki 页面给出的反汇编原样写成汇编 (srop/smallest.asm)。
#   -z noseparate-code  新版 ld 默认把文件头单独放在一页里, 代码从 0x401000 开始; 关掉之后文件头和代码在同一页,
#                       入口在 0x4000b0、"syscall; ret" 在 0x4000be, 与 wiki 一致
#   strip               去掉符号表 (原题是 stripped)
as -o srop/smallest.o srop/smallest.asm
ld -m elf_x86_64 -z noseparate-code -o srop/smallest srop/smallest.o
strip srop/smallest
rm -f srop/smallest.o
echo "[+] built srop/smallest"
