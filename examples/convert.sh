#!/usr/bin/env bash
# 转换 API 调用示例。
#
# 用法:
#   examples/convert.sh 输入.tar 输出.tar [服务地址]
#
# 映射表可用环境变量覆盖（JSON 数组，段为 {"container_id":C,"host_id":H,"size":N}
# 或 "C:H:N" 字符串）:
#   SRC_UID_MAP SRC_GID_MAP DST_UID_MAP DST_GID_MAP
#
# 示例:
#   SRC_UID_MAP='["0:100000:65536"]' DST_UID_MAP='["0:200000:65536"]' \
#     examples/convert.sh volume.tar converted.tar
set -euo pipefail

IN=${1:?"usage: convert.sh INPUT.tar OUTPUT.tar [BASE_URL]"}
OUT=${2:?"usage: convert.sh INPUT.tar OUTPUT.tar [BASE_URL]"}
BASE=${3:-http://localhost:8080}

SRC_UID_MAP=${SRC_UID_MAP:-'[{"container_id":0,"host_id":100000,"size":65536}]'}
SRC_GID_MAP=${SRC_GID_MAP:-'[{"container_id":0,"host_id":100000,"size":65536}]'}
DST_UID_MAP=${DST_UID_MAP:-'[{"container_id":0,"host_id":200000,"size":65536}]'}
DST_GID_MAP=${DST_GID_MAP:-'[{"container_id":0,"host_id":200000,"size":65536}]'}

http_code=$(curl -sS -o "$OUT" -w '%{http_code}' \
  -F "file=@${IN}" \
  -F "src_uid_map=${SRC_UID_MAP}" \
  -F "src_gid_map=${SRC_GID_MAP}" \
  -F "dst_uid_map=${DST_UID_MAP}" \
  -F "dst_gid_map=${DST_GID_MAP}" \
  "${BASE}/convert")

if [ "$http_code" != "200" ]; then
  echo "conversion failed (HTTP ${http_code}):" >&2
  cat "$OUT" >&2        # 错误响应是 JSON，逐路径列出问题
  rm -f "$OUT"          # 失败时不留下任何“整包”
  exit 1
fi

echo "ok: ${OUT}"
echo "解包（按数字属主，需要 root 才能落属主）: tar --numeric-owner -xpf ${OUT}"
