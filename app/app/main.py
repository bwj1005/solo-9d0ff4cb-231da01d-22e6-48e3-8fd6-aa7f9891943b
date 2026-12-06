"""FastAPI 入口：接收源宿主 TAR + 两端 uid_map/gid_map，返回换算后的 TAR。

POST /convert  (multipart/form-data)
  file         源宿主导出的未压缩 tar
  src_uid_map / src_gid_map / dst_uid_map / dst_gid_map
               JSON 数组，元素为 {"container_id":C,"host_id":H,"size":N}
               或 "C:H:N" 字符串

成功：200，application/x-tar，换算后的整包。
失败：4xx JSON，逐路径列出错误，不产出任何 tar 下载。
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile

from fastapi import FastAPI, File, Form, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from starlette.background import BackgroundTask

from app.mapping import MapError, Remapper, parse_map
from app.tarremap import ConversionError, TarFormatError, convert_tar

app = FastAPI(title="rootless-tar-remapper", version="1.0.0")

UPLOAD_CHUNK = 1 << 20


@app.get("/healthz")
def healthz():
    return {"ok": True}


def _parse_maps(src_uid_map: str, src_gid_map: str,
                dst_uid_map: str, dst_gid_map: str) -> Remapper:
    try:
        raw = [json.loads(s) for s in
               (src_uid_map, src_gid_map, dst_uid_map, dst_gid_map)]
    except json.JSONDecodeError as e:
        raise MapError(f"map is not valid JSON: {e}") from None
    return Remapper(
        parse_map(raw[0]), parse_map(raw[1]), parse_map(raw[2]), parse_map(raw[3])
    )


@app.post("/convert")
async def convert(
    file: UploadFile = File(...),
    src_uid_map: str = Form(...),
    src_gid_map: str = Form(...),
    dst_uid_map: str = Form(...),
    dst_gid_map: str = Form(...),
):
    try:
        remapper = _parse_maps(src_uid_map, src_gid_map, dst_uid_map, dst_gid_map)
    except MapError as e:
        return JSONResponse(status_code=400, content={"detail": str(e)})

    # 上传内容落盘（分块），后续两遍扫描都在磁盘文件上进行，
    # 内存占用与文件大小无关。
    workdir = tempfile.mkdtemp(prefix="tarremap-")
    src_path = os.path.join(workdir, "src.tar")
    dst_path = os.path.join(workdir, "dst.tar")
    try:
        with open(src_path, "wb") as out:
            while True:
                chunk = await file.read(UPLOAD_CHUNK)
                if not chunk:
                    break
                out.write(chunk)
    except Exception:
        shutil.rmtree(workdir, ignore_errors=True)
        raise
    finally:
        await file.close()

    try:
        stats = await run_in_threadpool(convert_tar, src_path, dst_path, remapper)
    except ConversionError as e:
        shutil.rmtree(workdir, ignore_errors=True)
        return JSONResponse(
            status_code=422,
            content={
                "detail": "conversion failed; the archive was not produced",
                "error_count": e.total,
                "errors": e.errors,
            },
        )
    except TarFormatError as e:
        shutil.rmtree(workdir, ignore_errors=True)
        return JSONResponse(status_code=400, content={"detail": f"invalid tar: {e}"})

    cleanup = BackgroundTask(shutil.rmtree, workdir, True)
    headers = {
        "X-Entries-Converted": str(stats["entries"]),
        "X-Hardlinks-Relocated": str(stats["hardlinks_relocated"]),
    }
    return FileResponse(
        dst_path,
        media_type="application/x-tar",
        filename="converted.tar",
        headers=headers,
        background=cleanup,
    )
