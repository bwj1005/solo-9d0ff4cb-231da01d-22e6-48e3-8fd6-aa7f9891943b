"""未压缩 TAR 的属主换算：两遍扫描、流式读写。

设计要点
--------
* 第一遍只读头部（数据区直接 seek 跳过），完成：
  - 解析 GNU 长名/长链接 ('L'/'K') 与 PAX 扩展头 ('x'/'g')；
  - 校验每个真实条目的 uid/gid 是否都能换算（源宿主->容器->目标宿主）；
  - 收集硬链接，校验链接目标在包内存在（允许指向普通文件或经硬链接链
    最终落到普通文件）；
  - 发现重复路径、坏校验和、包尾垃圾等问题。
  任何错误都在产出输出之前报出，整包不生成。
* 第二遍流式写出：普通条目按原顺序写；硬链接条目整体后置，并按
  “目标先出现”做拓扑排序，保证 GNU tar 顺序解包时目标已存在，
  link(2) 恢复同一 inode。
* 正文复制按 1 MiB 分块，内存占用与文件大小无关。
* 头部只重写 uid/gid（必要时连同 PAX 记录里的 uid=/gid=），mode、
  mtime、uname/gname、正文等原样保留；数字字段超 7 位八进制时按
  GNU base-256 编码。
"""

from __future__ import annotations

import posixpath
from collections import deque
from dataclasses import dataclass

from .mapping import Remapper

BLOCK = 512
NUL_BLOCK = b"\0" * BLOCK
RECORD = 10240  # GNU tar 默认 20 块一个 record，结尾补齐只是礼貌，不影响读取
COPY_CHUNK = 1 << 20
META_SIZE_CAP = 16 << 20  # L/K/x/g 元条目的数据上限，防恶意声明撑爆内存

REGULAR_TYPES = frozenset({b"0", b"\0", b"7"})
HARDLINK = b"1"
META_ATTACH = frozenset({b"x", b"L", b"K"})   # 语义上依附于下一个真实条目
META_STANDALONE = frozenset({b"g", b"V"})
UNSUPPORTED = frozenset({b"S", b"M"})         # 老式 GNU sparse / 多卷续块

MAX_ERRORS = 100  # 错误列表截断，避免超大响应


class TarFormatError(Exception):
    """输入不是合法的未压缩 tar。"""


class ConversionError(Exception):
    """换算失败；errors 为可 JSON 序列化的错误列表。"""

    def __init__(self, errors: list[dict], total: int):
        super().__init__(f"{total} conversion error(s)")
        self.errors = errors
        self.total = total


@dataclass
class Entry:
    offset: int            # 头部在源文件中的偏移
    data_offset: int       # 数据区偏移
    size: int              # 逻辑大小（头部 size 字段）
    stored: int            # 数据区占用（512 对齐）
    typeflag: bytes
    name: bytes = b""
    linkname: bytes = b""
    uid: int = 0           # 生效 uid（PAX 覆盖优先）
    gid: int = 0
    pax: dict | None = None        # x/g 条目解析出的 PAX 记录
    new_uid: int = -1      # 换算后的 uid（写入头部；PAX 场景同时写入 new_pax）
    new_gid: int = -1
    new_pax: dict | None = None    # uid/gid 换算后的 PAX 记录


@dataclass
class _Link:
    name: bytes          # 规范化后的链接名
    target: bytes        # 规范化后的链接目标
    group: list          # 该链接所属的条目组（含前置 meta 条目）


# ---------------------------------------------------------------- 基础工具

def _parse_number(field: bytes) -> int:
    """解析 tar 数字字段：八进制 ASCII 或 GNU base-256。"""
    if field[0] & 0x80:
        b = bytearray(field)
        b[0] &= 0x7F
        return int.from_bytes(bytes(b), "big")
    s = field.split(b"\0", 1)[0].strip()
    if not s:
        return 0
    return int(s, 8)


def _encode_number(value: int, length: int) -> bytes:
    """编码数字字段：优先八进制 ASCII，装不下用 GNU base-256。"""
    max_octal = (1 << (3 * (length - 1))) - 1
    if 0 <= value <= max_octal:
        return b"%0*o\0" % (length - 1, value)
    if value < 0 or value >= (1 << (8 * length - 1)):
        raise TarFormatError(f"number {value} does not fit in a {length}-byte tar field")
    b = value.to_bytes(length, "big")
    return bytes([b[0] | 0x80]) + b[1:]


def _checksum_ok(block: bytes) -> bool:
    try:
        stored = _parse_number(block[148:156])
    except ValueError:
        return False
    calc = sum(block[:148]) + 8 * 0x20 + sum(block[156:])
    return stored == calc


def _fix_checksum(header: bytearray) -> None:
    header[148:156] = b"        "
    header[148:156] = b"%06o\0 " % sum(header)


def _header_name(block: bytes) -> bytes:
    name = block[0:100].split(b"\0", 1)[0]
    if block[257:262] == b"ustar":  # POSIX/GNU 都带 ustar 魔数
        prefix = block[345:500].split(b"\0", 1)[0]
        if prefix:
            name = prefix + b"/" + name
    return name


def _norm(name: bytes) -> bytes:
    """规范化路径用于匹配：折叠 './'、重复斜杠、末尾斜杠。"""
    return posixpath.normpath(name)


def _display(name: bytes) -> str:
    return name.decode("utf-8", errors="replace")


# ---------------------------------------------------------------- PAX 记录

def _parse_pax(data: bytes) -> dict:
    records: dict[bytes, bytes] = {}
    i = 0
    while i < len(data):
        sp = data.find(b" ", i)
        if sp < 0:
            raise TarFormatError("malformed pax record: missing length separator")
        try:
            length = int(data[i:sp], 10)
        except ValueError:
            raise TarFormatError("malformed pax record: bad length") from None
        if length <= 0 or i + length > len(data):
            raise TarFormatError("malformed pax record: length out of range")
        rec = data[sp + 1 : i + length]
        if not rec.endswith(b"\n") or b"=" not in rec:
            raise TarFormatError("malformed pax record body")
        k, _, v = rec[:-1].partition(b"=")
        records[k] = v
        i += length
    return records


def _build_pax(records: dict) -> bytes:
    out = bytearray()
    for k, v in records.items():
        body = k + b"=" + v + b"\n"
        n = len(body) + 2  # 至少一位长度数字 + 空格
        while True:
            total = len(str(n)) + 1 + len(body)
            if total == n:
                break
            n = total
        out += str(n).encode("ascii") + b" " + body
    return bytes(out)


# ---------------------------------------------------------------- 第一遍：扫描

def _read_exact(f, n: int) -> bytes:
    data = f.read(n)
    if len(data) != n:
        raise TarFormatError("unexpected end of file inside entry data")
    return data


def _check_trailing(f) -> None:
    """第一个零块之后只允许还有零块（GNU tar 的 record 填充）。"""
    while True:
        chunk = f.read(RECORD)
        if not chunk:
            return
        if chunk.strip(b"\0"):
            raise TarFormatError("non-zero data found after the end-of-archive marker")


def _err(errors: list[dict], **kw) -> None:
    if len(errors) < MAX_ERRORS:
        errors.append(kw)


def _scan(f, remapper: Remapper):
    groups: list[list[Entry]] = []
    errors: list[dict] = []
    regular: set[bytes] = set()
    links: list[_Link] = []
    seen_nodes: dict[bytes, bytes] = {}

    pending: list[Entry] = []          # 等待依附到下一个真实条目的 meta 条目
    pending_longname: bytes | None = None
    pending_longlink: bytes | None = None
    pending_pax: dict = {}
    global_pax: dict = {}

    def remap_pair(name: bytes, uid, gid):
        """换算生效 uid/gid，返回 (新 uid, 新 gid)；失败记入 errors。

        PAX uid=/gid= 存在时头部字段在解包时不生效（生成端常写 0），
        因此只对生效值做校验，头部字段跟随生效值重写。
        """
        new_uid, reason = remapper.remap_uid(uid)
        if reason:
            _err(errors, path=_display(name), kind="unmappable-uid",
                 uid=uid, message=reason)
        new_gid, reason = remapper.remap_gid(gid)
        if reason:
            _err(errors, path=_display(name), kind="unmappable-gid",
                 gid=gid, message=reason)
        return (new_uid if new_uid is not None else 0,
                new_gid if new_gid is not None else 0)

    while True:
        offset = f.tell()
        block = f.read(BLOCK)
        if not block:
            raise TarFormatError("unexpected end of file: missing end-of-archive marker")
        if len(block) < BLOCK:
            raise TarFormatError(f"truncated header block at offset {offset}")
        if block == NUL_BLOCK:
            _check_trailing(f)
            break
        if not _checksum_ok(block):
            raise TarFormatError(f"bad header checksum at offset {offset}")

        typeflag = block[156:157]
        if typeflag in UNSUPPORTED:
            raise TarFormatError(
                f"unsupported entry type {typeflag.decode()!r} at offset {offset} "
                "(old GNU sparse / multi-volume)"
            )
        size = _parse_number(block[124:136])
        stored = (size + BLOCK - 1) // BLOCK * BLOCK
        data_offset = f.tell()
        h_uid = _parse_number(block[108:116])
        h_gid = _parse_number(block[116:124])

        if typeflag in META_ATTACH or typeflag in META_STANDALONE:
            if size > META_SIZE_CAP:
                raise TarFormatError(
                    f"meta entry of type {typeflag.decode()!r} at offset {offset} "
                    f"declares {size} bytes of data (cap {META_SIZE_CAP})"
                )
            data = _read_exact(f, size)
            if stored > size:
                _read_exact(f, stored - size)
            e = Entry(offset, data_offset, size, stored, typeflag)
            if typeflag == b"L":
                pending_longname = data.split(b"\0", 1)[0]
            elif typeflag == b"K":
                pending_longlink = data.split(b"\0", 1)[0]
            elif typeflag == b"x":
                e.pax = _parse_pax(data)
                pending_pax = e.pax
            elif typeflag == b"g":
                e.pax = _parse_pax(data)
                global_pax.update(e.pax)
                # 全局头里的 uid=/gid= 会作用于后续条目，也要换算
                new_pax = dict(e.pax)
                changed = False
                for key, remap in ((b"uid", remapper.remap_uid),
                                   (b"gid", remapper.remap_gid)):
                    if key in e.pax:
                        try:
                            old = int(e.pax[key], 10)
                        except ValueError:
                            raise TarFormatError("malformed pax value in global header") from None
                        new, reason = remap(old)
                        if reason:
                            _err(errors, path="<global pax header>",
                                 kind="unmappable-id", message=reason)
                        else:
                            new_pax[key] = str(new).encode("ascii")
                            changed = True
                e.new_pax = new_pax if changed else None
            if typeflag in META_ATTACH:
                pending.append(e)
            else:
                groups.append([e])
            continue

        # ---- 真实条目 ----
        name = pending_pax.get(b"path") or pending_longname or _header_name(block)
        linkname = (
            pending_pax.get(b"linkpath") or pending_longlink
            or block[157:257].split(b"\0", 1)[0]
        )
        uid = h_uid
        gid = h_gid
        for source in (global_pax, pending_pax):
            if b"uid" in source:
                try:
                    uid = int(source[b"uid"], 10)
                except ValueError:
                    raise TarFormatError("malformed pax uid value") from None
            if b"gid" in source:
                try:
                    gid = int(source[b"gid"], 10)
                except ValueError:
                    raise TarFormatError("malformed pax gid value") from None

        e = Entry(offset, data_offset, size, stored, typeflag,
                  name=name, linkname=linkname, uid=uid, gid=gid)
        e.new_uid, e.new_gid = remap_pair(name, uid, gid)

        # 依附的 x 条目里若带 uid=/gid=，也要换算（这才是解包时生效的值）
        group = pending + [e]
        for meta in pending:
            if meta.typeflag == b"x" and meta.pax:
                new_pax = dict(meta.pax)
                for key, kind in ((b"uid", "uid"), (b"gid", "gid")):
                    if key in meta.pax:
                        old = int(meta.pax[key], 10)
                        remap = remapper.remap_uid if kind == "uid" else remapper.remap_gid
                        new, reason = remap(old)
                        if reason:
                            _err(errors, path=_display(name),
                                 kind=f"unmappable-{kind}", message=reason,
                                 **{kind: old})
                        else:
                            new_pax[key] = str(new).encode("ascii")
                meta.new_pax = new_pax

        groups.append(group)
        pending = []
        pending_longname = pending_longlink = None
        pending_pax = {}

        # 登记用于硬链接校验与重复检测
        norm = _norm(name)
        if typeflag in REGULAR_TYPES:
            regular.add(norm)
        if typeflag == HARDLINK:
            links.append(_Link(norm, _norm(linkname), group))
        creates_node = typeflag in REGULAR_TYPES or typeflag in (
            b"1", b"2", b"3", b"4", b"5", b"6")
        if creates_node:
            prev = seen_nodes.get(norm)
            if prev is not None and (
                typeflag in REGULAR_TYPES or typeflag == HARDLINK
                or prev in REGULAR_TYPES or prev == HARDLINK
            ):
                _err(errors, path=_display(name), kind="duplicate-path",
                     message="path appears more than once as a file/hardlink; "
                             "inode identity after extraction would be ambiguous")
            else:
                seen_nodes[norm] = typeflag

        # 跳过数据区
        f.seek(stored, 1)

    if pending:  # 包尾悬空的 meta 条目：原样保留
        groups.append(pending)

    # ---- 硬链接目标校验（允许经硬链接链落到普通文件）----
    link_map = {l.name: l.target for l in links}

    def resolves(target: bytes, seen: set[bytes]) -> bool:
        while True:
            if target in regular:
                return True
            if target in seen:
                return False
            seen.add(target)
            nxt = link_map.get(target)
            if nxt is None:
                return False
            target = nxt

    for l in links:
        if not resolves(l.target, {l.name}):
            _err(errors, path=_display(l.name), kind="missing-link-target",
                 target=_display(l.target),
                 message="hard link target is not present in the archive "
                         "as a regular file (directly or via a link chain)")

    if errors:
        raise ConversionError(errors, total=len(errors))
    return groups, links, regular


# ---------------------------------------------------------------- 第二遍：写出

def _order_links(links: list[_Link], regular: set[bytes]) -> list[_Link]:
    """硬链接拓扑排序：目标（普通文件或已排定的链接）先出现。"""
    waiting: dict[bytes, list[_Link]] = {}
    ready: deque[_Link] = deque()
    for l in links:
        if l.target in regular:
            ready.append(l)
        else:
            waiting.setdefault(l.target, []).append(l)
    ordered: list[_Link] = []
    while ready:
        l = ready.popleft()
        ordered.append(l)
        for dep in waiting.pop(l.name, ()):
            ready.append(dep)
    if len(ordered) != len(links):  # 校验已保证无环，此处仅兜底
        done = {id(l) for l in ordered}
        ordered.extend(l for l in links if id(l) not in done)
    return ordered


def _write_entry(src, e: Entry, out) -> None:
    src.seek(e.offset)
    header = bytearray(_read_exact(src, BLOCK))
    if e.typeflag in (b"x", b"g") and e.new_pax is not None:
        data = _build_pax(e.new_pax)
        header[124:136] = _encode_number(len(data), 12)
        _fix_checksum(header)
        out.write(header)
        out.write(data)
        pad = (-len(data)) % BLOCK
        if pad:
            out.write(NUL_BLOCK[:pad])
        return
    if e.typeflag not in META_ATTACH and e.typeflag not in META_STANDALONE:
        header[108:116] = _encode_number(e.new_uid, 8)
        header[116:124] = _encode_number(e.new_gid, 8)
        _fix_checksum(header)
    out.write(header)
    # 数据区原样分块复制（含对齐填充）
    remaining = e.stored
    while remaining:
        chunk = src.read(min(COPY_CHUNK, remaining))
        if not chunk:
            raise TarFormatError("unexpected end of file while copying entry data")
        out.write(chunk)
        remaining -= len(chunk)


def convert_tar(src_path: str, dst_path: str, remapper: Remapper) -> dict:
    """把 src_path 的 tar 按 remapper 换算后写到 dst_path。

    成功返回统计信息；失败抛 ConversionError（带逐路径错误）或
    TarFormatError（输入不是合法 tar）。出错时不会产生输出文件。
    """
    with open(src_path, "rb") as f:
        groups, links, regular = _scan(f, remapper)

        link_groups = {id(l.group) for l in links}
        normal = [g for g in groups if id(g) not in link_groups]
        ordered_links = _order_links(links, regular)

        n_entries = 0
        with open(dst_path, "wb") as out:
            for group in normal:
                for e in group:
                    _write_entry(f, e, out)
                    n_entries += 1
            for l in ordered_links:
                for e in l.group:
                    _write_entry(f, e, out)
                    n_entries += 1
            out.write(NUL_BLOCK)
            out.write(NUL_BLOCK)
            tail = out.tell() % RECORD
            if tail:
                out.write(NUL_BLOCK * ((RECORD - tail) // BLOCK))

    return {
        "entries": n_entries,
        "hardlinks_relocated": len(links),
    }
