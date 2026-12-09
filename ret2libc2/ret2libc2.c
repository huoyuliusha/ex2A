/*
 * 实验 2A - ret2libc2 (ret2libc, 缺 "/bin/sh" 字符串)
 *
 * 漏洞: main() 里的 gets(s) 不检查长度, 可以溢出并覆盖返回地址
 * 利用条件: 二进制里有 system 和 gets 的 PLT 表项, 但整个二进制里没有 "/bin/sh",
 *           所以要先用 gets 把 "/bin/sh" 写进一段可写内存, 再让 system 以它为参数。
 *
 * 编译: gcc -m32 -std=gnu89 -O0 -fno-pie -fno-stack-protector -maccumulate-outgoing-args -no-pie -z lazy ret2libc2.c -o ret2libc2
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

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
        system("no_shell_QQ");
}

int main(void)
{
    char s[100];

    setvbuf(stdout, 0, 2, 0);
    setvbuf(stdin, 0, 1, 0);
    puts("Something surprise here, but I don't think it will work.");
    gets(s);
    printf("What do you think ?");
    return 0;
}
