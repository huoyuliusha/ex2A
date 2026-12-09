#!/usr/bin/env bash
# 一次性准备实验 2A 的环境 (WSL / Ubuntu / Debian)。
#
#   apt: gcc-multilib (32 位编译链)  gdb (调试)  python3-venv
#   pwntools: 装在独立的 venv 里 (默认 ~/.venvs/pwn), 不动系统自带的 Python
#
# 可用环境变量:
#   PWN_VENV    venv 的位置, 默认 ~/.venvs/pwn
#   PIP_INDEX   pip 使用的镜像, 默认官方源; 国内可设为 https://pypi.tuna.tsinghua.edu.cn/simple
#
# Kali 自带 pwntools, 不需要本脚本。
set -euo pipefail

VENV="${PWN_VENV:-$HOME/.venvs/pwn}"

echo "[*] 安装系统依赖 (需要 sudo)"
sudo apt-get update
sudo apt-get install -y gcc-multilib gdb python3-venv

echo "[*] 创建 venv 并安装 pwntools: $VENV"
[ -x "$VENV/bin/pip" ] || python3 -m venv "$VENV"
"$VENV/bin/pip" install -U pip pwntools ${PIP_INDEX:+-i "$PIP_INDEX"}

echo "[*] 检查 pwntools 能否汇编 32 位 shellcode"
"$VENV/bin/python" - <<'EOF'
from pwn import *
from pwnlib.version import __version__ as pwn_version
context(os='linux', arch='i386')
print('[+] pwntools %s, 32 位汇编正常: %s' % (pwn_version, asm('int 0x80').hex()))
EOF

echo "[+] 完成。之后用 ./build.sh 编译, ./run.sh <题目> 运行 exp。"
