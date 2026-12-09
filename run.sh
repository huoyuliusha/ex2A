#!/usr/bin/env bash
# 实验 2A exp 启动器: 自动挑选装有 pwntools 的 Python 来运行 exp。
#
# 用法:
#   ./run.sh <题目>                进入交互式 shell        例如 ./run.sh ret2libc3
#   ./run.sh <题目> <exp 文件名>    ret2libc2 有两种方案    例如 ./run.sh ret2libc2 exp2.py
#   ./run.sh all                   依次运行全部 7 个 exp, 验证都能拿到 shell (非交互)
#
# 也可以绕过本脚本直接运行: python3 ret2libc3/exp.py (要求该 python 装了 pwntools)
set -euo pipefail
cd "$(dirname "$0")"

if [ $# -eq 0 ]; then                       # 不带参数: 打印文件头的用法说明
    sed -n '/^# 用法:/,/^#$/s/^# \{0,1\}//p' "$0" | grep -vx '#'
    exit 0
fi

find_py() {
    local c
    for c in "${PWN_PY:-}" "$HOME/.venvs/pwn/bin/python" python3 python; do
        [ -n "$c" ] || continue
        if "$c" -c 'import pwn' >/dev/null 2>&1; then
            echo "$c"
            return 0
        fi
    done
    echo "[!] 找不到装有 pwntools 的 Python, 请先运行 ./setup.sh (或用 PWN_PY=/路径/python 指定)" >&2
    return 1
}
PY=$(find_py)

ALL=(ret2text:exp.py ret2shellcode:exp.py ret2syscall:exp.py ret2libc1:exp.py
     ret2libc2:exp.py ret2libc2:exp2.py ret2libc3:exp.py)

if [ "$1" = all ]; then
    pass=0 fail=0
    for item in "${ALL[@]}"; do
        dir=${item%%:*}; exp=${item##*:}
        printf '%-22s ' "$dir/$exp"
        # 非交互: exp 在拿到的 shell 里执行 "echo __PWN_OK__; id" 后退出; 60 秒还没结束算失败
        if out=$(cd "$dir" && timeout 60 "$PY" "$exp" 'echo __PWN_OK__; id' 2>&1) && grep -q '__PWN_OK__' <<<"$out"; then
            printf 'PASS  (%s)\n' "$(grep -o 'uid=[^ )]*' <<<"$out" | head -1)"
            pass=$((pass + 1))
        else
            printf 'FAIL\n'
            tail -n 6 <<<"$out" | sed 's/^/        /'
            fail=$((fail + 1))
        fi
    done
    echo "----------------------------------------"
    echo "通过 $pass / 失败 $fail"
    [ "$fail" -eq 0 ]
else
    [ -d "$1" ] || { echo "[!] 没有这道题: $1 (可选: $(printf '%s\n' "${ALL[@]%%:*}" | sort -u | tr '\n' ' '))" >&2; exit 1; }
    cd "$1" && "$PY" "${2:-exp.py}"
fi
