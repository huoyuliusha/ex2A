#!/usr/bin/env python3
"""量出 gets 溢出的填充长度 (课件 p20/p23 的动态调试方法)。

做法: 用 gdb 批处理模式在 main 里的 "call gets" 指令处下断点, 读出
        s   = [esp]  gets 的参数, 即缓冲区首地址 (call 之前由 mov [esp], eax 放入, 所以也等于 eax)
        ebp = $ebp   main 栈帧的 ebp
      从 s 首地址到保存的 ebp 有 (ebp - s) 个字节, 再加 4 跳过保存的 ebp,
      就是返回地址的偏移:                        offset = ebp - s + 4

只依赖 gdb 和 objdump。用法: python3 tools/find_offset.py ret2text/ret2text
"""
import re
import subprocess
import sys

path = sys.argv[1]

# 1) 从反汇编里找到 call gets 指令的地址 (动态链接显示为 gets@plt, 静态链接显示为 _IO_gets)
disasm = subprocess.check_output(['objdump', '-d', '--no-show-raw-insn', path], text=True)
match = re.search(r'^\s*([0-9a-f]+):\s+call\s+[0-9a-f]+ <(gets@plt|_IO_gets)>', disasm, re.M)
if not match:
    sys.exit('[!] 没有找到 call gets: %s' % path)
call_gets = int(match.group(1), 16)

# 2) gdb 批处理: 断在该指令处, 打印 [esp] (s 的地址) 和 ebp (按 32 位无符号数打印)
gdb_out = subprocess.check_output([
    'gdb', '-q', '-batch',
    '-ex', 'break *%#x' % call_gets,
    '-ex', 'run < /dev/null',
    '-ex', 'printf "S=%x EBP=%x EAX=%x\\n", *(unsigned int *)$esp, (unsigned int)$ebp, (unsigned int)$eax',
    path,
], stderr=subprocess.STDOUT, text=True)
regs = re.search(r'S=([0-9a-f]+) EBP=([0-9a-f]+) EAX=([0-9a-f]+)', gdb_out)
if not regs:
    sys.exit('[!] gdb 没有输出寄存器, 原始输出:\n%s' % gdb_out)
s, ebp, eax = (int(x, 16) for x in regs.groups())

print('[*] call gets 指令地址 : %#x' % call_gets)
print('[*] 缓冲区 s 首地址    : %#x   (eax = %#x)' % (s, eax))
print('[*] ebp                : %#x' % ebp)
print('[+] ebp - s = %#x  =>  offset = %#x + 4 = %d' % (ebp - s, ebp - s, ebp - s + 4))
