"""Freeze and resume a process: the laptop stand-in for a hypervisor that stops scheduling a VM.

Linux/macOS: SIGSTOP / SIGCONT (what host/starve_realm.sh does).
Windows:     NtSuspendProcess / NtResumeProcess.
"""
import os
import signal
import time


def _win(pid, suspend):
    import ctypes
    from ctypes import wintypes
    k32, nt = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("ntdll")
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    for f in (nt.NtSuspendProcess, nt.NtResumeProcess):
        f.argtypes, f.restype = [wintypes.HANDLE], ctypes.c_long
    h = k32.OpenProcess(0x0800, False, pid)          # PROCESS_SUSPEND_RESUME
    if not h:
        raise OSError(ctypes.get_last_error(), "OpenProcess failed")
    try:
        status = (nt.NtSuspendProcess if suspend else nt.NtResumeProcess)(h)
        if status != 0:
            raise OSError(f"NTSTATUS {status & 0xFFFFFFFF:#x}")
    finally:
        k32.CloseHandle(h)


def freeze(pid):
    _win(pid, True) if os.name == "nt" else os.kill(pid, signal.SIGSTOP)


def resume(pid):
    _win(pid, False) if os.name == "nt" else os.kill(pid, signal.SIGCONT)


def freeze_for(pid, seconds):
    freeze(pid)
    try:
        time.sleep(seconds)
    finally:
        resume(pid)
