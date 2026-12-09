/*
 * 实验 2A - ret2libc1 (ret2libc, 要素齐全)
 *
 * 漏洞: main() 里的 gets(s) 不检查长度, 可以溢出并覆盖返回地址
 * 利用条件: 二进制里有 system 的 PLT 表项, 也留有 "/bin/sh" 字符串,
 *           只需在栈上手工构造 system("/bin/sh") 的调用栈帧。
 *           secure() 执行的是 system("shell!?"), "/bin/sh" 字符串是另外留下的。
 *
 * 编译: gcc -m32 -std=gnu89 -O0 -fno-pie -fno-stack-protector -maccumulate-outgoing-args -no-pie -z lazy ret2libc1.c -o ret2libc1
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

/* 留在二进制里的 "/bin/sh": 字符串本身在 .rodata, 指向它的指针 shell 在 .data */
char *shell = "/bin/sh";

void secure(void)
{
    unsigned int v0;
    int input;
    int secretcode;

    v0 = time(0);
    srand(v0);
    secretcode = rand();
    scanf("%d", &input);
    if (input == secretcode)
        system("shell!?");
}

int main(void)
{
    char s[100];

    setvbuf(stdout, 0, 2, 0);
    setvbuf(stdin, 0, 1, 0);
    puts("RET2LIBC >_<");
    gets(s);
    return 0;
}
