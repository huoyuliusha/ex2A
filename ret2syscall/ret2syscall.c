/*
 * 实验 2A - ret2syscall
 *
 * 漏洞: main() 里的 gets(&v4) 不检查长度, 可以溢出并覆盖返回地址
 * 利用条件: 没有现成的 system, 也不能执行 shellcode (NX 开启), 但程序是静态链接的,
 *            代码段足够大, 可以从中找出 "pop reg; ret" 和 "int 0x80" 这些指令片段,
 *            二进制里也留有 "/bin/sh" 字符串, 可以自己拼出 execve("/bin/sh", 0, 0)。
 *
 * 编译: gcc -m32 -std=gnu89 -O0 -fno-pie -fno-stack-protector -maccumulate-outgoing-args -no-pie -z lazy -static ret2syscall.c -o ret2syscall
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/* 留在二进制里的 "/bin/sh" (放在可写的 .data 段)。静态链接的新版 glibc 只有在程序用到 system() 时
 * 才会链入这个字符串, 这里显式留下一个供 execve 使用。 */
char shell[] = "/bin/sh";

int main(void)
{
    int v4;

    setvbuf(stdout, 0, 2, 0);
    setvbuf(stdin, 0, 1, 0);
    puts("This time, no system() and NO SHELLCODE!!!");
    puts("What do you plan to do?");
    gets((char *)&v4);
    return 0;
}
