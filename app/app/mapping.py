"""uid_map / gid_map 解析与换算。

映射语义与 Linux user namespace 的 uid_map 一致，每段为
``{"container_id": C, "host_id": H, "size": N}``，表示
容器内 [C, C+N) 对应宿主 [H, H+N)。也兼容 ``"C:H:N"`` 字符串形式
（与 /proc/<pid>/uid_map 每行格式相同）。

换算按“同一容器身份”进行：

    源宿主 UID --src_map--> 容器 UID --dst_map--> 目标宿主 UID
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Segment:
    container_id: int
    host_id: int
    size: int


class MapError(ValueError):
    """映射表本身不合法。"""


class IdMap:
    """单向（一端）的 id 映射表，可含多段。"""

    def __init__(self, segments: list[Segment]):
        if not segments:
            raise MapError("map must contain at least one segment")
        self.segments = list(segments)
        # 按宿主侧、容器侧分别排序，便于查找；段与段不应重叠，重叠时先命中先生效。
        self._by_host = sorted(self.segments, key=lambda s: s.host_id)
        self._by_container = sorted(self.segments, key=lambda s: s.container_id)

    def host_to_container(self, host_id: int) -> int | None:
        for s in self._by_host:
            if s.host_id <= host_id < s.host_id + s.size:
                return s.container_id + (host_id - s.host_id)
        return None

    def container_to_host(self, container_id: int) -> int | None:
        for s in self._by_container:
            if s.container_id <= container_id < s.container_id + s.size:
                return s.host_id + (container_id - s.container_id)
        return None


def parse_segment(item) -> Segment:
    if isinstance(item, str):
        parts = item.split(":")
        if len(parts) != 3:
            raise MapError(f"invalid segment string {item!r}, expected 'container:host:size'")
        try:
            c, h, n = (int(p, 10) for p in parts)
        except ValueError:
            raise MapError(f"invalid segment string {item!r}: non-integer field") from None
    elif isinstance(item, dict):
        try:
            c = int(item["container_id"])
            h = int(item["host_id"])
            n = int(item["size"])
        except (KeyError, TypeError, ValueError) as e:
            raise MapError(
                f"invalid segment {item!r}: need integer container_id/host_id/size"
            ) from e
    else:
        raise MapError(f"invalid segment {item!r}: need object or 'c:h:s' string")
    if c < 0 or h < 0:
        raise MapError(f"invalid segment {item!r}: ids must be >= 0")
    if n <= 0:
        raise MapError(f"invalid segment {item!r}: size must be > 0")
    return Segment(c, h, n)


def parse_map(data) -> IdMap:
    """把 JSON 解析结果（段列表）转成 IdMap。"""
    if isinstance(data, dict) and "segments" in data:  # 允许包一层 {"segments": [...]}
        data = data["segments"]
    if not isinstance(data, (list, tuple)):
        raise MapError("map must be a JSON array of segments")
    return IdMap([parse_segment(item) for item in data])


class Remapper:
    """持有两端四张映射表，执行 宿主->容器->宿主 换算。"""

    def __init__(self, src_uid: IdMap, src_gid: IdMap, dst_uid: IdMap, dst_gid: IdMap):
        self.src_uid = src_uid
        self.src_gid = src_gid
        self.dst_uid = dst_uid
        self.dst_gid = dst_gid

    def remap_uid(self, uid: int) -> tuple[int | None, str | None]:
        """返回 (新 uid, None)；失败返回 (None, 原因)。"""
        container = self.src_uid.host_to_container(uid)
        if container is None:
            return None, f"uid {uid} is not covered by the source uid_map"
        host = self.dst_uid.container_to_host(container)
        if host is None:
            return None, (
                f"container uid {container} (from source uid {uid}) "
                "is not covered by the destination uid_map"
            )
        return host, None

    def remap_gid(self, gid: int) -> tuple[int | None, str | None]:
        container = self.src_gid.host_to_container(gid)
        if container is None:
            return None, f"gid {gid} is not covered by the source gid_map"
        host = self.dst_gid.container_to_host(container)
        if host is None:
            return None, (
                f"container gid {container} (from source gid {gid}) "
                "is not covered by the destination gid_map"
            )
        return host, None
