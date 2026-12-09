/*
 * 实验 2A - ret2libc3 (ret2libc, 缺 system 也缺 "/bin/sh")
 *
 * 漏洞: main() 里的 gets(s) 不检查长度, 可以溢出并覆盖返回地址
 * 利用条件: 二进制里既没有 system 也没有 "/bin/sh", 只能去用 libc 里的。
 *           但开了 ASLR, libc 的基址每次运行都不一样, 所以要先泄露一个 libc 地址
 *           (例如 puts(got[__libc_start_main])), 算出 libc 基址后再调用 system("/bin/sh")。
 *
 * 编译: gcc -m32 -std=gnu89 -O0 -fno-pie -fno-stack-protector -maccumulate-outgoing-args -no-pie -z lazy ret2libc3.c -o ret2libc3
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
        puts("no_shell_QQ");
}

int main(void)
{
    char s[100];

    setvbuf(stdout, 0, 2, 0);
    setvbuf(stdin, 0, 1, 0);
    puts("No surprise anymore, system disappeard QQ.");
    printf("Can you find it !?");
    gets(s);
    return 0;
}
