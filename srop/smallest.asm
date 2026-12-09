# 实验 2A - CTF-wiki 高级 ROP (SROP) 的例题 smallest
# 题目页面: https://ctf-wiki.org/pwn/linux/user-mode/stackoverflow/x86/advanced-rop/srop/  (示例一节)
#
# 题目程序一共 6 条指令 (照 wiki 页面给出的反汇编原样写成), 没有函数、没有栈帧, 入口 _start 就是全部逻辑:
# 把 0x400 字节从标准输入读到栈顶, 然后 ret。
# GNU as 语法 (Intel 汇编格式), 汇编和链接的命令见上级目录的 build.sh。

    .intel_syntax noprefix
    .global _start

    .section .text
_start:
    xor     rax, rax                # rax = 0, 即 SYS_read 的系统调用号
    mov     edx, 0x400              # count = 0x400 字节
    mov     rsi, rsp                # buf = 当前栈顶 (栈上没有留缓冲区, 读进来的数据直接盖住返回地址)
    mov     rdi, rax                # fd = 0 (标准输入)
    syscall                         # read(0, rsp, 0x400), 返回值 (读到的字节数) 放在 rax
    ret                             # 把栈顶 8 字节弹给 rip

    # 空的 .note.GNU-stack 段: 告诉链接器 "栈不需要可执行", 链接器据此生成 PT_GNU_STACK (RW), 即 NX enabled。
    # 不写这一段的话链接器不会生成该程序头, 内核会让栈可执行, 与原题的 checksec 结果 (NX enabled) 不符。
    .section .note.GNU-stack,"",@progbits
