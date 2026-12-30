# -*- coding: utf-8 -*-
"""FROK safe-mode render server (Render / Docker).

The website's "الآمنة" optimizer mode runs here instead of the browser:
a single FIFO worker encodes one video at a time, so every member waits in
line (queue position is reported while queued).

Auth: short-lived tickets minted by the FROK site (/api/render/ticket) and
signed with FROK_RENDER_SECRET (HMAC-SHA256). Ticket format:
    base64url(json({"u": uid, "exp": unix})) + "." + hex(hmac_sha256(secret, payload))
Only one active job per owner (queued or processing): a second submit returns
the existing job so a user cannot jump the line with parallel uploads.

Endpoints:
    GET  /health                       -> liveness + queue counters
    POST /jobs  (multipart video + ticket) -> { ok, id, position, queueLength }
    GET  /jobs/{id}?ticket=...         -> { status, position, progress, ... }
    GET  /jobs/{id}/download?ticket=...-> MP4 file (when done)
"""
import base64
import collections
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse

SECRET = os.environ.get("FROK_RENDER_SECRET", "").strip()
MAX_UPLOAD_BYTES = int(float(os.environ.get("FROK_RENDER_MAX_MB", "300")) * 1024 * 1024)
MAX_DURATION = float(os.environ.get("FROK_RENDER_MAX_SECONDS", "300"))
RETENTION_SECONDS = int(os.environ.get("FROK_RENDER_RETENTION", "2400"))
STALE_JOB_SECONDS = int(os.environ.get("FROK_RENDER_STALE", "5400"))
WORK_DIR = Path(os.environ.get("FROK_RENDER_DIR", "/tmp/frok-render"))
WORK_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_ORIGINS = [o.strip() for o in os.environ.get(
    "FROK_RENDER_ORIGINS",
    "https://frok.pages.dev,https://frok.dev,https://f4k.vercel.app,https://frokk.vercel.app",
).split(",") if o.strip()]

CRF = 18
MAX_SHORT = 1080
MAX_LONG = 1920
MAX_FPS = int(os.environ.get("FROK_RENDER_MAX_FPS", "120") or "120")
SUPPORTED_FPS = 60 if MAX_FPS < 120 else 120
TONEMAP = ("zscale=t=linear:npl=100,format=gbrpf32le,zscale=p=bt709,"
           "tonemap=hable:desat=0,zscale=t=bt709:m=bt709:r=tv,format=yuv420p")

JOBS = {}
JOB_ORDER = collections.deque()
LOCK = threading.RLock()
CV = threading.Condition(LOCK)


# --------------------------------------------------------------------------- tickets
def verify_ticket(ticket):
    """Returns the owner uid for a valid, unexpired ticket or None."""
    if not SECRET or not ticket or "." not in ticket:
        return None
    try:
        payload, sig = ticket.rsplit(".", 1)
        expected = hmac.new(SECRET.encode("utf-8"), payload.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        pad = "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload + pad).decode("utf-8"))
        if int(data.get("exp") or 0) < int(time.time()):
            return None
        uid = str(data.get("u") or "").strip()
        return uid or None
    except Exception:
        return None


# --------------------------------------------------------------------------- probes
def ffprobe_info(path):
    """Returns {duration, width, height, fps, has_audio, hdr} from ffprobe."""
    info = {"duration": 0.0, "width": 0, "height": 0, "fps": 30.0, "has_audio": False, "hdr": False}
    try:
        out = subprocess.run(
            ["ffprobe", "-v", "error", "-print_format", "json", "-show_format", "-show_streams", str(path)],
            capture_output=True, text=True, timeout=30,
        )
        data = json.loads(out.stdout or "{}")
    except Exception:
        return info
    fmt = data.get("format") or {}
    try:
        info["duration"] = max(0.0, float(fmt.get("duration") or 0))
    except (TypeError, ValueError):
        pass
    for st in (data.get("streams") or []):
        kind = st.get("codec_type")
        if kind == "audio":
            info["has_audio"] = True
        elif kind == "video" and not info["width"]:
            try:
                info["width"] = int(st.get("width") or 0)
                info["height"] = int(st.get("height") or 0)
            except (TypeError, ValueError):
                pass
            rate = str(st.get("avg_frame_rate") or st.get("r_frame_rate") or "30/1")
            try:
                num, den = rate.split("/", 1)
                fps = float(num) / float(den) if float(den) else 0.0
                if fps > 0:
                    info["fps"] = fps
            except Exception:
                pass
            transfer = str(st.get("color_transfer") or "").lower()
            pix = str(st.get("pix_fmt") or "").lower()
            side = str(st.get("color_primaries") or "").lower()
            if transfer in ("smpte2084", "arib-std-b67") or side == "bt2020" or "10" in pix or "12" in pix:
                info["hdr"] = True
    return info


def target_size(w, h):
    if w <= 0 or h <= 0:
        return 0, 0
    short_edge = min(w, h)
    long_edge = max(w, h)
    scale = 1.0
    if short_edge > MAX_SHORT or long_edge > MAX_LONG:
        scale = min(MAX_SHORT / short_edge, MAX_LONG / long_edge)
    tw = max(2, int(w * scale) // 2 * 2)
    th = max(2, int(h * scale) // 2 * 2)
    return tw, th


def build_ffmpeg_args(src, dst, info):
    # Output is locked to 1080p: 60fps normally, 120fps when the source is 120
    # and the server is configured for it (FROK_RENDER_MAX_FPS >= 120).
    tw, th = target_size(info["width"], info["height"])
    fps = int(info.get("target_fps") or (120 if (SUPPORTED_FPS >= 120 and (info.get("fps") or 0) > 90) else 60))
    fps = 120 if (fps >= 120 and SUPPORTED_FPS >= 120) else 60
    vf = []
    if info["hdr"]:
        vf.append(TONEMAP)
    if tw and th:
        vf.append(f"scale={tw}:{th}:flags=lanczos")
    vf.append(f"fps={fps}")
    args = [
        "ffmpeg", "-hide_banner", "-nostdin", "-y",
        "-i", str(src),
        "-map", "0:v:0",
    ]
    if info["has_audio"]:
        args += ["-map", "0:a:0?"]
    args += [
        "-vf", ",".join(vf),
        "-c:v", "libx264", "-preset", "veryfast", "-crf", str(CRF),
        "-profile:v", "high", "-pix_fmt", "yuv420p",
        "-g", str(fps * 2),
        "-color_primaries", "bt709", "-color_trc", "bt709", "-colorspace", "bt709",
    ]
    if info["has_audio"]:
        args += ["-c:a", "aac", "-b:a", "192k", "-ar", "48000"]
    else:
        args += ["-an"]
    args += [
        "-threads", str(max(1, min(4, os.cpu_count() or 2))),
        "-movflags", "+faststart",
        "-progress", "pipe:1", "-nostats",
        str(dst),
    ]
    return args


# --------------------------------------------------------------------------- queue
def _queue_len_locked():
    active = sum(1 for j in JOBS.values() if j["status"] in ("queued", "processing"))
    return active


def _position_locked(job_id):
    job = JOBS.get(job_id)
    if not job:
        return 0
    if job["status"] == "processing":
        return 1
    if job["status"] != "queued":
        return 0
    processing = 1 if any(j["status"] == "processing" for j in JOBS.values()) else 0
    try:
        ids = [jid for jid in JOB_ORDER if jid in JOBS and JOBS[jid]["status"] == "queued"]
        return processing + ids.index(job_id) + 1
    except ValueError:
        return 0


def _public(job_id):
    with LOCK:
        job = JOBS.get(job_id)
        if not job:
            return None
        return {
            "ok": True,
            "id": job["id"],
            "status": job["status"],
            "position": _position_locked(job_id),
            "queueLength": _queue_len_locked(),
            "progress": round(float(job.get("progress") or 0), 1),
            "error": job.get("error"),
            "name": job.get("name") or "",
            "size": job.get("in_size") or 0,
            "outSize": job.get("out_size") or 0,
            "duration": round(float(job.get("duration") or 0), 1),
            "seconds": round(max(0.0, time.time() - job["created"]), 1),
        }


def _run_job(job_id):
    with LOCK:
        job = JOBS.get(job_id)
        if not job or job["status"] != "processing":
            return
        job["progress"] = 0.0
        src = Path(job["in_path"])
        dst = Path(job["out_path"])
        duration = float(job.get("duration") or 0)
        info = job["info"]
    try:
        args = build_ffmpeg_args(src, dst, info)
        err_path = src.parent / "ffmpeg.log"
        timeout = float(os.environ.get("FROK_RENDER_FFMPEG_TIMEOUT", "1200"))
        started = time.time()
        timed_out = False
        with open(err_path, "w", encoding="utf-8", errors="replace") as errf:
            proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=errf,
                                    text=True, bufsize=1)
            assert proc.stdout is not None
            for line in proc.stdout:
                line = line.strip()
                if line.startswith("out_time_us=") or line.startswith("out_time_ms="):
                    try:
                        us = int(line.split("=", 1)[1])
                    except ValueError:
                        continue
                    if duration > 0:
                        with LOCK:
                            j = JOBS.get(job_id)
                            if j:
                                j["progress"] = max(0.0, min(99.0, (us / 1_000_000.0) / duration * 100.0))
                if time.time() - started > timeout:
                    timed_out = True
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    break
            rc = proc.wait()
        if timed_out:
            raise RuntimeError("ffmpeg_timeout")
        if rc != 0 or not dst.is_file() or dst.stat().st_size == 0:
            try:
                err_text = err_path.read_text(encoding="utf-8", errors="replace") if err_path.is_file() else ""
            except Exception:
                err_text = ""
            tail = " | ".join([ln for ln in err_text.splitlines() if ln.strip()][-4:])[:400]
            raise RuntimeError(tail or "ffmpeg_exit_%s" % rc)
        with LOCK:
            j = JOBS.get(job_id)
            if j:
                j["status"] = "done"
                j["progress"] = 100.0
                j["out_size"] = dst.stat().st_size
                j["finished"] = time.time()
    except Exception as exc:  # noqa: BLE001
        with LOCK:
            j = JOBS.get(job_id)
            if j:
                j["status"] = "error"
                j["error"] = str(exc)[:300]
                j["finished"] = time.time()
    finally:
        for p in (src, src.parent / "ffmpeg.log"):
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass


def _worker_loop():
    while True:
        with CV:
            while True:
                while JOB_ORDER and JOB_ORDER[0] not in JOBS:
                    JOB_ORDER.popleft()
                if JOB_ORDER:
                    job_id = JOB_ORDER[0]
                    job = JOBS.get(job_id)
                    if job and job["status"] == "queued":
                        break
                    JOB_ORDER.popleft()
                    continue
                CV.wait(timeout=30)
        # take the next queued job and mark it processing atomically
        with CV:
            if JOB_ORDER and JOB_ORDER[0] == job_id:
                JOB_ORDER.popleft()
            j = JOBS.get(job_id)
            if not j or j["status"] != "queued":
                continue
            j["status"] = "processing"
            j["started"] = time.time()
            j["progress"] = 0.0
        _run_job(job_id)


def _cleanup_loop():
    while True:
        time.sleep(60)
        now = time.time()
        stale = []
        with LOCK:
            for jid, job in list(JOBS.items()):
                finished = float(job.get("finished") or 0)
                if job["status"] in ("done", "error") and finished and now - finished > RETENTION_SECONDS:
                    stale.append(jid)
                elif now - float(job.get("created") or now) > STALE_JOB_SECONDS:
                    stale.append(jid)
            for jid in stale:
                job = JOBS.pop(jid, None)
                if job:
                    for p in (job.get("in_path"), job.get("out_path")):
                        try:
                            if p and Path(p).exists():
                                Path(p).unlink()
                        except OSError:
                            pass


threading.Thread(target=_worker_loop, daemon=True).start()
threading.Thread(target=_cleanup_loop, daemon=True).start()


# --------------------------------------------------------------------------- app
app = FastAPI(title="FROK Safe Render Server", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS or ["*"],
    allow_origin_regex=r"^http://(localhost|127\.0\.0\.1)(:\d{1,5})?$",
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=["*"],
    max_age=86400,
)


def _err(status, code, message=None):
    body = {"ok": False, "error": code}
    if message:
        body["message"] = message
    return JSONResponse(body, status_code=status)


@app.get("/")
@app.get("/health")
def health():
    try:
        ff = subprocess.run(["ffmpeg", "-version"], capture_output=True, text=True, timeout=10)
        ff_ok = ff.returncode == 0
    except Exception:
        ff_ok = False
    with LOCK:
        queued = sum(1 for j in JOBS.values() if j["status"] == "queued")
        processing = sum(1 for j in JOBS.values() if j["status"] == "processing")
        done = sum(1 for j in JOBS.values() if j["status"] == "done")
    return {
        "ok": True,
        "service": "frok-render-server",
        "version": "1.0.0",
        "ffmpeg": ff_ok,
        "configured": bool(SECRET),
        "queue": {"queued": queued, "processing": processing, "done": done},
        "maxMb": int(MAX_UPLOAD_BYTES / 1024 / 1024),
        "maxSeconds": int(MAX_DURATION),
        "maxFps": SUPPORTED_FPS,
        "accept": "1080p 60fps" + (" / 120fps" if SUPPORTED_FPS >= 120 else ""),
    }


@app.post("/jobs")
async def create_job(request: Request, video: UploadFile = File(...), ticket: str = Form("")):
    uid = verify_ticket(ticket)
    if not uid:
        return _err(401, "bad_ticket", "تذكرة الدخول غير صالحة — حدّث الصفحة وحاول مرة ثانية.")
    with LOCK:
        for jid, job in JOBS.items():
            if job.get("owner") == uid and job["status"] in ("queued", "processing"):
                pub = _public(jid)
                pub.update({"error": "already_queued"})
                return JSONResponse(pub, status_code=409)

    safe_name = re.sub(r"[^A-Za-z0-9._\-\u0600-\u06FF]+", "_", os.path.basename(video.filename or "video"))[:80] or "video"
    job_id = uuid.uuid4().hex[:16]
    folder = WORK_DIR / job_id
    folder.mkdir(parents=True, exist_ok=True)
    src = folder / ("in_" + safe_name)
    dst = folder / "out.mp4"

    total = 0
    try:
        with open(src, "wb") as fh:
            while True:
                chunk = await video.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="too_large")
                fh.write(chunk)
    except HTTPException:
        shutil.rmtree(folder, ignore_errors=True)
        return _err(413, "too_large", "الملف أكبر من الحد المسموح للوضع الآمن.")
    finally:
        try:
            await video.close()
        except Exception:
            pass

    if total == 0:
        shutil.rmtree(folder, ignore_errors=True)
        return _err(400, "empty_file", "الملف فاضي — اختر فيديو ثاني.")

    info = ffprobe_info(src)
    if info["duration"] > MAX_DURATION > 0:
        shutil.rmtree(folder, ignore_errors=True)
        return _err(413, "too_long", "الفيديو أطول من الحد المسموح للوضع الآمن (٥ دقائق).")
    if info["width"] <= 0 or info["height"] <= 0:
        shutil.rmtree(folder, ignore_errors=True)
        return _err(400, "not_video", "ما قدرنا نقرأ الفيديو — تأكد إنه ملف فيديو صالح.")

    # «الآمنة» تقبل فقط 1080p بمعدل 60 إطار/ث (أو 120 إذا كان السيرفر يتحمّلها).
    short_edge = min(info["width"], info["height"])
    long_edge = max(info["width"], info["height"])
    if short_edge != 1080 or long_edge > 1920:
        shutil.rmtree(folder, ignore_errors=True)
        return _err(422, "must_1080p", "الوضع الآمن يقبل فقط فيديو 1080p (1080×1920 أو 1920×1080).")
    src_fps = float(info.get("fps") or 0)
    near60 = abs(src_fps - 60) <= 2.5
    near120 = SUPPORTED_FPS >= 120 and abs(src_fps - 120) <= 4.5
    if not (near60 or near120):
        shutil.rmtree(folder, ignore_errors=True)
        msg = "الوضع الآمن يقبل فقط 1080p بمعدل 60 إطار/ث" + (" أو 120 إطار/ث." if SUPPORTED_FPS >= 120 else ".")
        return _err(422, "must_60fps", msg)
    info["target_fps"] = 120 if near120 else 60

    job = {
        "id": job_id,
        "owner": uid,
        "name": safe_name,
        "status": "queued",
        "progress": 0.0,
        "error": None,
        "created": time.time(),
        "in_path": str(src),
        "out_path": str(dst),
        "in_size": total,
        "out_size": 0,
        "duration": info["duration"],
        "info": info,
    }
    with CV:
        JOBS[job_id] = job
        JOB_ORDER.append(job_id)
        CV.notify_all()
        pub = _public(job_id)
    return pub


@app.get("/jobs/{job_id}")
def job_status(job_id: str, ticket: str = Query("")):
    uid = verify_ticket(ticket)
    if not uid:
        return _err(401, "bad_ticket")
    with LOCK:
        job = JOBS.get(job_id)
        if not job:
            return _err(404, "job_not_found", "انتهت الجلسة على السيرفر — أعد المحاولة.")
        if job.get("owner") != uid:
            return _err(403, "forbidden")
        return _public(job_id)


@app.get("/jobs/{job_id}/download")
def job_download(job_id: str, ticket: str = Query("")):
    uid = verify_ticket(ticket)
    if not uid:
        return _err(401, "bad_ticket")
    with LOCK:
        job = JOBS.get(job_id)
        if not job:
            return _err(404, "job_not_found")
        if job.get("owner") != uid:
            return _err(403, "forbidden")
        if job["status"] != "done":
            return _err(409, "not_ready")
        out = Path(job["out_path"])
        name = re.sub(r"\.[A-Za-z0-9]+$", "", job.get("name") or "video")
        download_name = "frok_%s_safe.mp4" % (name[:60] or "video")
    if not out.is_file():
        return _err(404, "output_missing")
    return FileResponse(str(out), media_type="video/mp4", filename=download_name)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
