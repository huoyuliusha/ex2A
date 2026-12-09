/*
 * 实验 2A - ret2shellcode
 *
 * 漏洞: main() 里的 gets(s) 不检查长度, 可以溢出并覆盖返回地址
 * 利用条件: 程序会把输入 strncpy 到全局数组 buf2 (.bss)。本题关闭了 NX (数据段可执行),
 *            所以 .bss 里的数据可以直接当作代码执行:
 *            把 shellcode 写进 buf2, 再把返回地址覆盖成 buf2 的地址。
 *
 * 编译: 见 ../build.sh (gcc -m32 ... -z execstack, 再把数据段改成可执行, 新内核上 .bss 才能运行 shellcode)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

char buf2[100] = {};

int main(void)
{
    char s[100];

    setvbuf(stdout, 0, 2, 0);
    setvbuf(stdin, 0, 1, 0);
    puts("No system for you this time !!!");
    gets(s);
    strncpy(buf2, s, 0x64u);
    printf("bye bye ~");
    return 0;
}
