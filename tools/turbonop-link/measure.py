"""Runs a process in a Windows job object and measures it: wall time, the
user and kernel CPU time of it and everything it starts, and the job's peak
commit."""

import ctypes
import subprocess
import time
from ctypes import wintypes

KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
NTDLL = ctypes.WinDLL("ntdll")

CREATE_SUSPENDED = 0x4
JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION = 1
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9


class IoCounters(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class BasicLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD)]


class ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", BasicLimits),
        ("IoInfo", IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t)]


class Accounting(ctypes.Structure):
    _fields_ = [
        ("TotalUserTime", ctypes.c_longlong),
        ("TotalKernelTime", ctypes.c_longlong),
        ("ThisPeriodTotalUserTime", ctypes.c_longlong),
        ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
        ("TotalPageFaultCount", wintypes.DWORD),
        ("TotalProcesses", wintypes.DWORD),
        ("ActiveProcesses", wintypes.DWORD),
        ("TotalTerminatedProcesses", wintypes.DWORD)]


KERNEL32.CreateJobObjectW.restype = wintypes.HANDLE
KERNEL32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
KERNEL32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
KERNEL32.QueryInformationJobObject.argtypes = [
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]
KERNEL32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
KERNEL32.CloseHandle.argtypes = [wintypes.HANDLE]
KERNEL32.GetSystemTimes.argtypes = [ctypes.c_void_p] * 3
NTDLL.NtResumeProcess.argtypes = [wintypes.HANDLE]


def query(job, kind, into):
    if not KERNEL32.QueryInformationJobObject(
            job, kind, ctypes.byref(into), ctypes.sizeof(into), None):
        raise ctypes.WinError(ctypes.get_last_error())
    return into


def run(words, directory, environment, log, timeout=3600, helpers=False):
    """Runs `words` in `directory`, its output to the file `log`. Returns its
    exit code and measures: `wall`, `user`, `kernel`, `cpu` (seconds) and
    `commit` (MiB).

    The linker's command ends before its worker process has given back its
    memory. The wall time is the command's; the CPU time is all of it, so
    this returns once nothing is left running. With `helpers`, what the
    command leaves running is ended instead, and the measures are its own:
    link.exe at times starts a program (vctip.exe) that outlives it by
    minutes."""
    job = KERNEL32.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        with open(log, "wb") as out:
            start = time.perf_counter()
            process = subprocess.Popen(
                words, cwd=directory, env=environment, stdout=out,
                stderr=subprocess.STDOUT, creationflags=CREATE_SUSPENDED)
            handle = wintypes.HANDLE(int(process._handle))
            if not KERNEL32.AssignProcessToJobObject(job, handle):
                error = ctypes.WinError(ctypes.get_last_error())
                process.kill()
                raise error
            NTDLL.NtResumeProcess(handle)
            code = process.wait(timeout)
            wall = time.perf_counter() - start
        deadline = time.monotonic() + 120
        while not helpers and query(
                job, JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION, Accounting()).ActiveProcesses:
            if time.monotonic() > deadline:
                raise RuntimeError("the linker left a process running for two minutes")
            time.sleep(0.005)
        used = query(job, JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION, Accounting())
        memory = query(job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, ExtendedLimits())
    finally:
        KERNEL32.TerminateJobObject(job, 1)
        KERNEL32.CloseHandle(job)
    user, kernel = used.TotalUserTime / 1e7, used.TotalKernelTime / 1e7
    return code, {"wall": wall, "user": user, "kernel": kernel, "cpu": user + kernel,
                  "commit": memory.PeakJobMemoryUsed / 2**20}


def busy(seconds=2.0):
    """The share of the machine's processors busy over the next `seconds`."""
    def times():
        idle, kernel, user = (ctypes.c_ulonglong() for _ in range(3))
        KERNEL32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user))
        return idle.value, kernel.value + user.value  # (Kernel time includes idle.)
    idle, total = times()
    time.sleep(seconds)
    idle_now, total_now = times()
    return 1 - (idle_now - idle) / max(total_now - total, 1)
