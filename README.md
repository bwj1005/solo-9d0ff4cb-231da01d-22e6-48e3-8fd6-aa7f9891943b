# rootless-tar-remapper

rootless 容器跨宿主迁移时，卷里记录的是**源宿主** subuid/subgid 段的数字属主；
搬到新宿主后必须换算到**目标宿主**的段，否则容器内看到的属主全错。
本服务接收源宿主导出的**未压缩 TAR** 和两端的 `uid_map`/`gid_map`，
按**同一容器身份**换算每个条目的 UID/GID，输出可直接用
`tar --numeric-owner` 解包的新包。

## 换算语义

每段映射为 `{"container_id": C, "host_id": H, "size": N}`（也接受 `"C:H:N"`
字符串，与 `/proc/<pid>/uid_map` 每行同构），可有多段：

```
源宿主 UID  --src_map-->  容器 UID  --dst_map-->  目标宿主 UID
```

任一环找不到映射即视为**无法映射**，报错并带路径，整包不产出。

## 快速开始

```bash
docker compose up -d --build     # 服务监听 8080 -> 容器 8000
curl -s http://localhost:8080/healthz
```

## 转换 API

`POST /convert`，`multipart/form-data`：

| 字段 | 说明 |
|---|---|
| `file` | 源宿主导出的未压缩 tar |
| `src_uid_map` / `src_gid_map` | 源宿主映射（JSON 数组） |
| `dst_uid_map` / `dst_gid_map` | 目标宿主映射（JSON 数组） |

* 成功：`200 application/x-tar`，换算后的整包（响应头带
  `X-Entries-Converted`、`X-Hardlinks-Relocated`）。
* 失败：`422`（无法映射 / 链接目标缺失 / 路径重复）或 `400`
  （映射表非法、输入不是合法 tar），JSON 逐路径列出错误，**不产出 tar**。

### 调用示例

```bash
curl -sS -o converted.tar \
  -F "file=@volume.tar" \
  -F 'src_uid_map=[{"container_id":0,"host_id":100000,"size":65536}]' \
  -F 'src_gid_map=[{"container_id":0,"host_id":100000,"size":65536}]' \
  -F 'dst_uid_map=[{"container_id":0,"host_id":200000,"size":65536}]' \
  -F 'dst_gid_map=[{"container_id":0,"host_id":200000,"size":65536}]' \
  http://localhost:8080/convert

# 解包（恢复数字属主需要 root；--numeric-owner 忽略包内属主名字符串）
tar --numeric-owner -xpf converted.tar
```

也可以直接用脚本（映射可用环境变量覆盖）：

```bash
SRC_UID_MAP='["0:100000:65536"]' DST_UID_MAP='["0:200000:65536"]' \
  examples/convert.sh volume.tar converted.tar
```

错误响应示例：

```json
{
  "detail": "conversion failed; the archive was not produced",
  "error_count": 1,
  "errors": [
    {"path": "vol/bad-tail", "kind": "unmappable-uid", "uid": 150000,
     "message": "uid 150000 is not covered by the source uid_map"}
  ]
}
```

## 设计要点

* **两遍扫描，先验后产**：第一遍只读头部（数据区 seek 跳过），完成全部
  uid/gid 可映射性校验、硬链接目标存在性校验、重复路径与包尾垃圾检测；
  任何错误都在写输出之前报出，因此**包尾才出现的坏条目也不会漏出半个包**。
* **硬链接后置 + 拓扑排序**：硬链接条目（连同其前置 PAX/长名元条目）整体
  移到包尾，并按“目标先出现”拓扑排序（支持链接的链接）。GNU tar 顺序
  解包时目标已存在，`link(2)` 恢复**同一 inode**。
* **流式读写**：上传落盘、正文 1 MiB 分块复制、响应从磁盘流回，
  正文内存占用与文件大小无关（compose 里给了 512m 内存上限作演示）。
* **只动属主**：头部仅重写 uid/gid 字段并重算校验和，mode、mtime、
  uname/gname、正文逐字节保留；数字字段超 7 位八进制时用 GNU base-256。
* **PAX / GNU 扩展**：解析 `x`/`g` PAX 头并改写其中的 `uid=`/`gid=`，
  `path`/`linkpath` 与 GNU `L`/`K` 长名照常生效；PAX 头存在时 ust​​ar
  头部的 uid 字段以 PAX 为准（生成端常写 0）。

## 测试与实测结果

`tests/test_remap.py`（18 个用例，本机 Python 3.11 + GNU tar 1.34 全绿）：

```
pytest tests/ -q  →  18 passed in ~10s
```

* **跨段映射**：源 `0:100000:1000 + 1000:200000:1000`，目标
  `0:300000:1000 + 1000:400000:1000`；`200005→400005`、`200999→400999`
  （段尾）、段间空洞 `150000` 判不可映射、目标端缺段判不可映射。✔
* **前置硬链接**：原始包 GNU tar 解包直接报错
  `tar: vol/hardlink: Cannot hard link to 'vol/secret': No such file or
  directory`（exit 2）；转换后硬链接移到包尾，GNU tar 解包 exit 0，
  `secret` 与 `hardlink` **inode 相同**（nlink=2）。✔
* **硬链接链**：`L2→L1→F` 且 `L2` 在包首，三者解出同一 inode。✔
* **包尾失败**：最后一个条目 uid 落入空洞 → `422`，错误只含该路径
  （`vol/bad-tail`, uid 150000），响应为 JSON 而非 tar。✔
* **缺失链接目标**：`vol/dangling → vol/absent` → `422`，
  `kind=missing-link-target`，path/target 齐全。✔
* **大文件流式**：对运行中的服务 POST **1 GiB** tar，进程 RSS
  基线 54276 kB → 峰值 54284 kB（**+8 kB**）；输出 1073745920 字节，
  GNU tar 校验通过。✔
* **权限位/正文**：setuid `04750`、目录 `0750`、symlink 目标、
  1 MiB 随机正文 sha256 全部原样。✔
* **大 UID**：`3000007`（超八进制 7 位）经 base-256 往返为 `5000007`，
  GNU tar `--numeric-owner` 列表确认；PAX 格式包（uid 在 `x` 头 +
  120 字符长名）同样换算正确。✔

本地直接跑服务（无 Docker 时）：

```bash
pip install -r app/requirements.txt
cd app && uvicorn app.main:app --port 8080
```

## 未完成项 / 限制

* **未在本环境跑通 Docker Compose**：交付环境没有 docker，compose/Dockerfile
  只做了静态校验（YAML 解析、路径核对）；镜像构建未实测。服务本体已通过
  同命令（`uvicorn app.main:app`）在裸环境完整验证。
* **老式 GNU sparse（`S`）与多卷（`M`）条目**：直接判非法输入（400），
  不做换算；PAX 方式的 sparse（`GNU.sparse.*`）可原样通过。
* **同一路径多次出现**（重复文件/硬链接条目）：判 `duplicate-path` 拒绝，
  因为后置硬链接会改变覆盖语义；目录条目重复不受影响。
* **uname/gname 字符串**原样保留，不解包端查不到同名用户——这正是要求
  用 `--numeric-owner` 解包的原因。
* 错误列表最多返回前 100 条（`error_count` 为总数）；超大包的临时文件
  依赖 `TMPDIR` 所在磁盘有足够空间（输入+输出约 2 倍包大小）。
