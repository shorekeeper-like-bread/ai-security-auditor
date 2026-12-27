"""Chạy chương trình con và bảo đảm dừng được cả cây tiến trình."""
import ctypes
import os
import signal
import subprocess

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class _Group:
    """Job Object của Windows: đóng handle là hệ điều hành dừng mọi tiến trình bên trong."""

    def __init__(self, proc: subprocess.Popen):
        self.proc = proc
        self.job = None
        if os.name != "nt":
            return
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.restype = ctypes.c_void_p
        k32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        self.k32 = k32
        # JOBOBJECT_EXTENDED_LIMIT_INFORMATION dài 144 byte trên x64, LimitFlags nằm ở byte 16
        info = (ctypes.c_byte * 144)()
        ctypes.c_uint32.from_buffer(info, 16).value = 0x2000  # KILL_ON_JOB_CLOSE
        job = k32.CreateJobObjectW(None, None)
        if job and k32.SetInformationJobObject(job, 9, info, 144) and k32.AssignProcessToJobObject(
            job, int(proc._handle)
        ):
            self.job = job

    def kill(self) -> None:
        if self.job:
            self.k32.TerminateJobObject(self.job, 1)
        elif os.name == "nt":
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(self.proc.pid)], capture_output=True,
                           creationflags=NO_WINDOW)
        else:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def close(self) -> None:
        if self.job:
            self.k32.CloseHandle(self.job)
            self.job = None


def spawn(args: list[str], **kw) -> tuple[subprocess.Popen, _Group]:
    if os.name == "nt":
        kw["creationflags"] = kw.get("creationflags", 0) | NO_WINDOW
    else:
        kw["start_new_session"] = True
    proc = subprocess.Popen(args, **kw)
    return proc, _Group(proc)


def run(args: list[str], timeout: float, **kw) -> tuple[int | None, str]:
    """Chạy và gom đầu ra. Hết giờ thì dừng cả cây và trả mã None."""
    proc, group = spawn(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kw)
    try:
        out, _ = proc.communicate(timeout=timeout)
        return proc.returncode, out.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        group.kill()
        out, _ = proc.communicate()
        return None, out.decode("utf-8", "replace")
    finally:
        group.close()
