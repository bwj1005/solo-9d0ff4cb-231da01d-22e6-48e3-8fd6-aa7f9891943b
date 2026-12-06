"""rootless-tar-remapper 测试。

覆盖：跨段映射、前置硬链接（GNU tar 解包同 inode）、硬链接链、
包尾失败（整包不出）、缺失链接目标、base-256 大 UID、PAX uid 重写、
大文件流式转换的内存上界、权限位/正文保留、HTTP API 行为。
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

from app.mapping import Remapper, parse_map            # noqa: E402
from app.tarremap import ConversionError, TarFormatError, convert_tar  # noqa: E402

# ---------------------------------------------------------------- 映射表
# 源：容器 0-999 -> 宿主 100000-100999；容器 1000-1999 -> 宿主 200000-200999；
#     容器 2000-2099 -> 宿主 3000000-3000099（超八进制，走 base-256）
# 目标：容器 0-999 -> 宿主 300000-...；容器 1000-1999 -> 宿主 400000-...；
#     容器 2000-2099 -> 宿主 5000000-...
SRC_UID = [
    {"container_id": 0, "host_id": 100000, "size": 1000},
    {"container_id": 1000, "host_id": 200000, "size": 1000},
    {"container_id": 2000, "host_id": 3000000, "size": 100},
]
DST_UID = [
    {"container_id": 0, "host_id": 300000, "size": 1000},
    {"container_id": 1000, "host_id": 400000, "size": 1000},
    {"container_id": 2000, "host_id": 5000000, "size": 100},
]
SRC_GID = [
    {"container_id": 0, "host_id": 110000, "size": 1000},
    {"container_id": 1000, "host_id": 210000, "size": 1000},
]
DST_GID = [
    {"container_id": 0, "host_id": 310000, "size": 1000},
    {"container_id": 1000, "host_id": 410000, "size": 1000},
]


def make_remapper():
    return Remapper(
        parse_map(SRC_UID), parse_map(SRC_GID), parse_map(DST_UID), parse_map(DST_GID)
    )


# ---------------------------------------------------------------- 夹具构造

def build_tar(path, entries, format=tarfile.GNU_FORMAT):
    """entries: dict 列表，按给定顺序写入（可故意把硬链接排在目标前）。"""
    with tarfile.open(path, "w", format=format) as tf:
        for e in entries:
            ti = tarfile.TarInfo(e["name"])
            ti.mode = e.get("mode", 0o644)
            ti.uid = e.get("uid", 100000)
            ti.gid = e.get("gid", 110000)
            ti.mtime = e.get("mtime", 1_700_000_000)
            ti.uname = e.get("uname", "u")
            ti.gname = e.get("gname", "g")
            kind = e.get("type", "file")
            if kind == "file":
                data = e.get("data", b"")
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            elif kind == "datafile":  # 大文件：外部提供可读对象
                ti.size = e["size"]
                tf.addfile(ti, e["fileobj"])
            elif kind == "dir":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            elif kind == "link":
                ti.type = tarfile.LNKTYPE
                ti.linkname = e["target"]
                tf.addfile(ti)
            elif kind == "symlink":
                ti.type = tarfile.SYMTYPE
                ti.linkname = e["target"]
                tf.addfile(ti)
    return path


def convert(tmp_path, entries, format=tarfile.GNU_FORMAT):
    src = build_tar(str(tmp_path / "src.tar"), entries, format)
    dst = str(tmp_path / "dst.tar")
    stats = convert_tar(src, dst, make_remapper())
    return src, dst, stats


def gnu_tar_listing(tar_path):
    """GNU tar 按数字属主列出，返回 [(uid, gid, mode, name)]。"""
    out = subprocess.run(
        ["tar", "--numeric-owner", "-tvf", tar_path],
        check=True, capture_output=True, text=True,
    ).stdout
    rows = []
    for line in out.splitlines():
        m = re.match(r"^(\S+)\s+(\d+)/(\d+)\s+\d+\s+\S+\s+\S+\s+(.+)$", line)
        assert m, f"unparsable tar listing line: {line!r}"
        mode_str, uid, gid, name = m.groups()
        rows.append((int(uid), int(gid), mode_str, name))
    return rows


def gnu_tar_extract(tar_path, dest):
    os.makedirs(dest, exist_ok=True)
    subprocess.run(
        ["tar", "--numeric-owner", "-xpf", tar_path, "-C", dest],
        check=True, capture_output=True, text=True,
    )


# ---------------------------------------------------------------- 单元：映射

def test_cross_segment_mapping():
    r = make_remapper()
    assert r.remap_uid(100005) == (300005, None)      # 第一段
    assert r.remap_uid(200005) == (400005, None)      # 跨段：第二段 -> 第二段
    assert r.remap_uid(200999) == (400999, None)      # 段尾
    assert r.remap_uid(3000007) == (5000007, None)    # base-256 大号段
    assert r.remap_gid(110009) == (310009, None)
    assert r.remap_gid(210009) == (410009, None)
    uid, reason = r.remap_uid(150000)                 # 段间空洞
    assert uid is None and "source uid_map" in reason
    uid, reason = r.remap_uid(201000)                 # 源第二段之外
    assert uid is None


def test_map_string_form():
    m = parse_map(["0:100000:65536", "65536:500000:10"])
    assert m.host_to_container(100001) == 1
    assert m.container_to_host(65536 + 5) == 500005


def test_destination_gap_unmappable():
    # 源覆盖容器 0-1999，目标只覆盖容器 0-999：容器身份在目标端无映射
    r = Remapper(
        parse_map(SRC_UID), parse_map(SRC_GID),
        parse_map([{"container_id": 0, "host_id": 300000, "size": 1000}]),
        parse_map(DST_GID),
    )
    uid, reason = r.remap_uid(200005)  # 容器 1005，目标端没有
    assert uid is None and "destination uid_map" in reason


# ---------------------------------------------------------------- 基本换算

BASIC_ENTRIES = [
    {"name": "vol", "type": "dir", "mode": 0o750, "uid": 100001, "gid": 110001},
    {"name": "vol/data.bin", "type": "file", "mode": 0o4755,
     "uid": 100005, "gid": 110007, "data": os.urandom(1024 * 1024)},
    {"name": "vol/second", "type": "file", "mode": 0o640,
     "uid": 200005, "gid": 210009, "data": b"hello" * 1000},
    {"name": "vol/sym", "type": "symlink", "target": "data.bin",
     "uid": 100000, "gid": 110000},
]


def test_basic_remap_preserves_mode_content(tmp_path):
    src, dst, stats = convert(tmp_path, BASIC_ENTRIES)

    with tarfile.open(src) as tf:
        src_members = {m.name: m for m in tf.getmembers()}
        src_data = {n: tf.extractfile(m).read()
                    for n, m in src_members.items() if m.isfile()}
    with tarfile.open(dst) as tf:
        dst_members = {m.name: m for m in tf.getmembers()}
        dst_data = {n: tf.extractfile(m).read()
                    for n, m in dst_members.items() if m.isfile()}

    assert set(dst_members) == set(src_members)
    for name, m in src_members.items():
        d = dst_members[name]
        assert d.mode == m.mode, name            # 权限位原样
        assert d.mtime == m.mtime, name
        if m.issym():
            assert d.linkname == m.linkname
    for name, data in src_data.items():          # 正文原样
        assert hashlib.sha256(dst_data[name]).digest() == hashlib.sha256(data).digest()

    assert dst_members["vol"].uid == 300001 and dst_members["vol"].gid == 310001
    assert dst_members["vol/data.bin"].uid == 300005
    assert dst_members["vol/data.bin"].gid == 310007
    assert dst_members["vol/second"].uid == 400005    # 跨段
    assert dst_members["vol/second"].gid == 410009

    # GNU tar 读到的数字属主与预期一致
    listing = {name: (uid, gid) for uid, gid, _, name in gnu_tar_listing(dst)}
    assert listing["vol/data.bin"] == (300005, 310007)
    assert listing["vol/second"] == (400005, 410009)

    # GNU tar 能完整解包
    dest = tmp_path / "x"
    gnu_tar_extract(dst, str(dest))
    with open(dest / "vol/data.bin", "rb") as f:
        assert hashlib.sha256(f.read()).digest() == hashlib.sha256(
            src_data["vol/data.bin"]).digest()
    assert os.stat(dest / "vol").st_mode & 0o7777 == 0o750
    assert os.stat(dest / "vol/data.bin").st_mode & 0o7777 == 0o4755


# ---------------------------------------------------------------- 硬链接

def test_front_hardlink_gnu_tar_same_inode(tmp_path):
    """硬链接排在目标普通文件之前：输出必须能被 GNU tar 解出同一 inode。"""
    payload = b"inode-shared-content" * 100
    entries = [
        {"name": "vol", "type": "dir", "mode": 0o755},
        {"name": "vol/link", "type": "link", "target": "vol/real",
         "uid": 100002, "gid": 110002},                      # 前置硬链接
        {"name": "vol/real", "type": "file", "data": payload,
         "uid": 100003, "gid": 110003},
    ]
    src, dst, _ = convert(tmp_path, entries)

    # 输出中目标文件必须先于硬链接出现
    with tarfile.open(dst) as tf:
        order = [m.name for m in tf.getmembers()]
    assert order.index("vol/real") < order.index("vol/link"), order

    dest = tmp_path / "x"
    gnu_tar_extract(dst, str(dest))
    st_real = os.stat(dest / "vol/real")
    st_link = os.stat(dest / "vol/link")
    assert st_real.st_ino == st_link.st_ino          # 同一 inode
    assert st_real.st_nlink == 2
    with open(dest / "vol/link", "rb") as f:
        assert f.read() == payload


def test_hardlink_chain_resolved(tmp_path):
    """链接的链接：L2->L1->F，且 L2 在包里最前。"""
    entries = [
        {"name": "L2", "type": "link", "target": "L1"},
        {"name": "L1", "type": "link", "target": "F"},
        {"name": "F", "type": "file", "data": b"chain-data"},
    ]
    src, dst, _ = convert(tmp_path, entries)
    dest = tmp_path / "x"
    gnu_tar_extract(dst, str(dest))
    inos = {os.stat(dest / n).st_ino for n in ("F", "L1", "L2")}
    assert len(inos) == 1


def test_missing_link_target_rejected(tmp_path):
    entries = [
        {"name": "vol/dangling", "type": "link", "target": "vol/absent"},
        {"name": "vol/ok", "type": "file", "data": b"x"},
    ]
    src = build_tar(str(tmp_path / "src.tar"), entries)
    dst = str(tmp_path / "dst.tar")
    with pytest.raises(ConversionError) as ei:
        convert_tar(src, dst, make_remapper())
    err = ei.value.errors[0]
    assert err["kind"] == "missing-link-target"
    assert err["path"] == "vol/dangling" and err["target"] == "vol/absent"
    assert not os.path.exists(dst)                 # 整包不产出


# ---------------------------------------------------------------- 失败场景

def test_tail_failure_unmappable_uid(tmp_path):
    """无法映射的编号出现在包尾：报错带路径，整包不产出。"""
    entries = [
        {"name": "vol/good", "type": "file", "data": b"fine", "uid": 100005},
        {"name": "vol/bad-at-tail", "type": "file", "data": b"bad",
         "uid": 150000},                              # 段间空洞，且在包尾
    ]
    src = build_tar(str(tmp_path / "src.tar"), entries)
    dst = str(tmp_path / "dst.tar")
    with pytest.raises(ConversionError) as ei:
        convert_tar(src, dst, make_remapper())
    paths = [e["path"] for e in ei.value.errors]
    assert paths == ["vol/bad-at-tail"], paths       # 只报问题路径
    assert ei.value.errors[0]["uid"] == 150000
    assert not os.path.exists(dst)


def test_duplicate_file_path_rejected(tmp_path):
    entries = [
        {"name": "vol/f", "type": "file", "data": b"1"},
        {"name": "vol/f", "type": "file", "data": b"2"},
    ]
    src = build_tar(str(tmp_path / "src.tar"), entries)
    with pytest.raises(ConversionError) as ei:
        convert_tar(src, str(tmp_path / "dst.tar"), make_remapper())
    assert ei.value.errors[0]["kind"] == "duplicate-path"


def test_trailing_garbage_rejected(tmp_path):
    src = build_tar(str(tmp_path / "src.tar"),
                    [{"name": "f", "type": "file", "data": b"x"}])
    with open(src, "ab") as f:                       # 结束标记后塞垃圾
        f.write(b"JUNK" * 200)
    with pytest.raises(TarFormatError):
        convert_tar(src, str(tmp_path / "dst.tar"), make_remapper())


# ---------------------------------------------------------------- 大 UID / PAX

def test_base256_large_ids(tmp_path):
    entries = [
        {"name": "big", "type": "file", "data": b"big-uid",
         "uid": 3000007, "gid": 110000},              # > 八进制 7 位，base-256
    ]
    src, dst, _ = convert(tmp_path, entries)
    with tarfile.open(dst) as tf:
        m = tf.getmembers()[0]
        assert m.uid == 5000007 and m.gid == 310000
    listing = {name: (uid, gid) for uid, gid, _, name in gnu_tar_listing(dst)}
    assert listing["big"] == (5000007, 310000)        # GNU tar 也认


def test_pax_uid_and_longname(tmp_path):
    long_name = "vol/" + "d" * 120 + "/file"          # 触发 PAX path
    entries = [
        {"name": long_name, "type": "file", "data": b"pax-data",
         "uid": 3000007, "gid": 110000},              # 触发 PAX uid
    ]
    src, dst, _ = convert(tmp_path, entries, format=tarfile.PAX_FORMAT)
    with tarfile.open(dst) as tf:
        m = tf.getmembers()[0]
        assert m.name == long_name
        assert m.uid == 5000007 and m.gid == 310000   # PAX uid 已被改写
        assert tf.extractfile(m).read() == b"pax-data"
    listing = {name: (uid, gid) for uid, gid, _, name in gnu_tar_listing(dst)}
    assert listing[long_name] == (5000007, 310000)


# ---------------------------------------------------------------- 大文件流式

def _vmhwm_kb():
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith("VmHWM"):
                return int(line.split()[1])
    raise RuntimeError("VmHWM not found")


def test_large_file_streaming(tmp_path):
    """512 MiB 正文：转换前后进程内存高水位几乎不涨。"""
    import gc

    size = 512 * 1024 * 1024
    data_file = tmp_path / "zeros.bin"
    with open(data_file, "wb") as f:
        f.truncate(size)                              # 稀疏文件，读出来是零

    # 预热：先跑一遍小转换，让解释器/分配器进入稳态
    convert(tmp_path, [{"name": "w", "type": "file", "data": b"w" * 10}])
    gc.collect()
    before = _vmhwm_kb()

    src = str(tmp_path / "big-src.tar")
    with tarfile.open(src, "w", format=tarfile.GNU_FORMAT) as tf:
        ti = tarfile.TarInfo("vol/huge")
        ti.size = size
        ti.uid, ti.gid, ti.mode = 100005, 110005, 0o600
        with open(data_file, "rb") as f:
            tf.addfile(ti, f)
    dst = str(tmp_path / "big-dst.tar")
    convert_tar(src, dst, make_remapper())
    gc.collect()
    after = _vmhwm_kb()

    assert os.path.getsize(dst) >= size
    delta_mb = (after - before) / 1024
    assert delta_mb < 64, f"memory grew by {delta_mb:.1f} MiB for a 512 MiB file"

    # 内容一致（零的 sha256）
    h = hashlib.sha256()
    with tarfile.open(dst) as tf:
        f = tf.extractfile("vol/huge")
        while True:
            chunk = f.read(4 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    zero_sha = hashlib.sha256()
    zero_sha.update(b"\0" * size)
    assert h.digest() == zero_sha.digest()


# ---------------------------------------------------------------- HTTP API

@pytest.fixture()
def client():
    from fastapi.testclient import TestClient
    from app.main import app
    return TestClient(app)


def _post(client, tar_path, **overrides):
    maps = {
        "src_uid_map": json.dumps(SRC_UID),
        "src_gid_map": json.dumps(SRC_GID),
        "dst_uid_map": json.dumps(DST_UID),
        "dst_gid_map": json.dumps(DST_GID),
    }
    maps.update(overrides)
    with open(tar_path, "rb") as f:
        return client.post(
            "/convert",
            files={"file": ("volume.tar", f, "application/x-tar")},
            data=maps,
        )


def test_api_convert_ok(client, tmp_path):
    entries = [
        {"name": "vol/link", "type": "link", "target": "vol/real"},
        {"name": "vol/real", "type": "file", "data": b"api-data", "uid": 100005},
    ]
    src = build_tar(str(tmp_path / "src.tar"), entries)
    r = _post(client, src)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/x-tar"
    out = tmp_path / "out.tar"
    out.write_bytes(r.content)
    dest = tmp_path / "x"
    gnu_tar_extract(str(out), str(dest))
    assert os.stat(dest / "vol/real").st_ino == os.stat(dest / "vol/link").st_ino
    with tarfile.open(out) as tf:
        m = tf.getmember("vol/real")
        assert m.uid == 300005


def test_api_tail_failure_422(client, tmp_path):
    entries = [
        {"name": "good", "type": "file", "data": b"g", "uid": 100000},
        {"name": "bad-tail", "type": "file", "data": b"b", "uid": 150000},
    ]
    src = build_tar(str(tmp_path / "src.tar"), entries)
    r = _post(client, src)
    assert r.status_code == 422
    body = r.json()
    assert body["error_count"] == 1
    assert body["errors"][0]["path"] == "bad-tail"
    assert "application/json" in r.headers["content-type"]  # 不是 tar 下载


def test_api_missing_link_target_422(client, tmp_path):
    entries = [{"name": "dangling", "type": "link", "target": "nowhere"}]
    src = build_tar(str(tmp_path / "src.tar"), entries)
    r = _post(client, src)
    assert r.status_code == 422
    assert r.json()["errors"][0]["target"] == "nowhere"


def test_api_bad_map_400(client, tmp_path):
    src = build_tar(str(tmp_path / "src.tar"),
                    [{"name": "f", "type": "file", "data": b"x"}])
    r = _post(client, src, dst_uid_map="not-json")
    assert r.status_code == 400


def test_api_not_a_tar_400(client, tmp_path):
    junk = tmp_path / "junk.tar"
    junk.write_bytes(b"this is not a tar" * 100)
    r = _post(client, str(junk))
    assert r.status_code == 400
