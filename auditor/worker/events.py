"""Worker báo tiến độ cho máy chủ: mỗi dòng stdout là một sự kiện JSON."""
import json
import os
import sys
import threading
import time


class Events:
    def __init__(self):
        # giữ stdout riêng cho sự kiện; mọi lệnh print lạc đều sang stderr (file log)
        self.out = os.fdopen(os.dup(1), "w", encoding="utf-8", newline="\n")
        os.dup2(2, 1)
        sys.stdout = sys.stderr
        # tiến trình con không được kế thừa ống stdin: Windows treo chúng khi luồng listen đang chờ đọc ống đó
        self.commands = os.fdopen(os.dup(0), encoding="utf-8", errors="replace")
        null = os.open(os.devnull, os.O_RDONLY)
        os.dup2(null, 0)
        os.close(null)
        self.lock = threading.Lock()
        self.stage_no = 0
        self.last_progress = 0.0
        self.last_log = 0.0
        self.stop_ai = threading.Event()

    def listen(self) -> None:
        def loop():
            for line in self.commands:
                if line.strip() == "stop_ai":
                    self.stop_ai.set()
        threading.Thread(target=loop, daemon=True).start()

    def emit(self, type_: str, **data) -> None:
        line = json.dumps({"type": type_, "data": data}, ensure_ascii=False)
        with self.lock:
            self.out.write(line + "\n")
            self.out.flush()

    def stage(self, no: int, status: str, summary: str = "", seconds: float | None = None) -> None:
        self.stage_no = no
        self.emit("stage", stage=no, status=status, summary=summary, seconds=seconds)

    def log(self, text: str, level: str = "info", often: bool = False, **extra) -> None:
        """often=True: dòng lặp nhiều, chỉ giữ khoảng 8 dòng mỗi giây."""
        now = time.monotonic()
        if often and now - self.last_log < 0.12:
            return
        self.last_log = now
        self.emit("log", stage=self.stage_no, level=level, text=text, **extra)

    def progress(self, percent: float, eta: float | None = None, force: bool = False) -> bool:
        now = time.monotonic()
        if not force and now - self.last_progress < 0.25:
            return False
        self.last_progress = now
        self.emit("progress", percent=round(min(percent, 100), 1), eta=None if eta is None else round(eta))
        return True
