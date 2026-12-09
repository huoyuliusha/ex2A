/*
 * 实验 2A - ret2text
 *
 * 漏洞: main() 里的 gets(s) 不检查长度, 可以溢出并覆盖返回地址
 * 可利用代码: secure() 里的 system("/bin/sh")。正常流程必须猜中 secretcode
 *             才能到达, 但攻击者可以直接跳到那里。
 *
 * 编译: gcc -m32 -std=gnu89 -O0 -fno-pie -fno-stack-protector -maccumulate-outgoing-args -no-pie -z lazy ret2text.c -o ret2text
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
        system("/bin/sh");
}

int main(void)
{
    char s[100];

    setvbuf(stdout, 0, 2, 0);
    setvbuf(stdin, 0, 1, 0);
    puts("There is something amazing here, do you know anything?");
    gets(s);
    printf("Maybe I will tell you next time !");
    return 0;
}
