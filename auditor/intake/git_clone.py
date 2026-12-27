"""Tải mã từ link Git https, không hỏi mật khẩu, không chạy hook, không kéo submodule."""
import os
import re
import shutil
import subprocess
import time
from urllib.parse import urlsplit

from .. import paths, procs
from ..config import GIT_MAX_BYTES, GIT_TIMEOUT


class CloneError(ValueError):
    pass


def check_url(url: str) -> str:
    url = url.strip()
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname or re.search(r"[\s\x00-\x1f]", url):
        raise CloneError("Link phải bắt đầu bằng https://, ví dụ https://github.com/ten/du-an")
    if u.username or u.password:
        raise CloneError("Link có chứa tài khoản hoặc token. Hãy xóa phần đó, ứng dụng không lưu mật khẩu.")
    return url


def _size(top: str) -> int:
    return sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(top) for f in fs
               if os.path.exists(os.path.join(d, f)))


def clone(url: str, dest, on_line=lambda text: None) -> None:
    git = shutil.which("git")
    if not git:
        raise CloneError("Máy chưa có Git.")
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never", "GIT_LFS_SKIP_SMUDGE": "1",
           "GIT_ALLOW_PROTOCOL": "https", "LC_ALL": "C"}
    args = [git, "-c", "credential.helper=", "-c", "core.longpaths=true", "-c", "core.autocrlf=false",
            "-c", "core.symlinks=false", "clone", "--depth", "1", "--single-branch", "--no-tags", "--template=",
            "--", check_url(url), str(dest)]
    log = paths.sub("logs") / f"git-{os.getpid()}.log"
    with open(log, "wb") as out:
        proc, group = procs.spawn(args, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=out)
        start = time.monotonic()
        try:
            while proc.poll() is None:
                time.sleep(0.5)
                spent = time.monotonic() - start
                if spent > GIT_TIMEOUT:
                    raise CloneError("Tải mã quá 5 phút nên đã dừng.")
                size = _size(str(dest))
                if size > GIT_MAX_BYTES:
                    raise CloneError("Kho mã lớn hơn 1 GB nên đã dừng.")
                on_line(f"Đang tải mã từ {urlsplit(url).hostname}: {size / 1e6:.1f} MB")
        finally:
            if proc.poll() is None:
                group.kill()
                proc.wait()
            group.close()
    text = log.read_text("utf-8", "replace").strip()
    log.unlink(missing_ok=True)
    if proc.returncode:
        low = text.lower()
        if "could not read username" in low or "not found" in low or "authentication" in low:
            raise CloneError("Không thấy kho mã, hoặc kho này cần đăng nhập. Hãy clone về máy rồi chọn thư mục.")
        if "could not resolve host" in low:
            raise CloneError("Không kết nối được tới máy chủ Git. Kiểm tra mạng.")
        raise CloneError("Git báo lỗi: " + (text.splitlines() or ["không rõ"])[-1][:300])
