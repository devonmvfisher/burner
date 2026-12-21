# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Devon Fisher
"""Outside process-RAM verifier for Passage Burner (Windows).

Usage:
  1. Open passage-burner.exe and type a unique marker string into the chat or composer,
     for example: ZEBRA-QUARTZ-BURNER-9914
  2. Run: python tools/verify_shred.py ZEBRA-QUARTZ-BURNER-9914
     Expect: N copies found in passage-burner.exe RAM (UTF-8 and/or UTF-16LE).
  3. Click SHRED in passage-burner.exe.
  4. Run: python tools/verify_shred.py ZEBRA-QUARTZ-BURNER-9914
     Expect: 0 copies found in passage-burner.exe RAM.
"""

import ctypes
import ctypes.wintypes as wt
import subprocess
import sys

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("PartitionId", wt.WORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
    ]


def find_pids(exe_name: str = "passage-burner.exe") -> list[int]:
    out = subprocess.check_output(
        ["tasklist", "/FI", f"IMAGENAME eq {exe_name}", "/FO", "CSV", "/NH"],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    pids = []
    for line in out.splitlines():
        parts = [p.strip('"') for p in line.split(",")]
        if len(parts) >= 2 and parts[0].lower() == exe_name.lower():
            try:
                pids.append(int(parts[1]))
            except ValueError:
                pass
    return pids


def count_in_process(pid: int, needles: list[bytes]) -> int:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = wt.HANDLE
    k32.VirtualQueryEx.argtypes = [
        wt.HANDLE,
        ctypes.c_void_p,
        ctypes.POINTER(MEMORY_BASIC_INFORMATION),
        ctypes.c_size_t,
    ]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    k32.ReadProcessMemory.argtypes = [
        wt.HANDLE,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    k32.ReadProcessMemory.restype = wt.BOOL

    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        raise OSError(f"OpenProcess failed for PID {pid}")
    total = 0
    try:
        addr = 0
        mbi = MEMORY_BASIC_INFORMATION()
        mbi_size = ctypes.sizeof(mbi)
        while k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), mbi_size):
            size = mbi.RegionSize
            readable = (
                mbi.State == MEM_COMMIT
                and not (mbi.Protect & PAGE_GUARD)
                and not (mbi.Protect & PAGE_NOACCESS)
                and 0 < size <= 64 * 1024 * 1024
            )
            if readable:
                buf = (ctypes.c_char * size)()
                read_n = ctypes.c_size_t(0)
                if k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(read_n)):
                    data = buf.raw[: read_n.value]
                    for needle in needles:
                        total += data.count(needle)
            next_addr = addr + size
            if next_addr <= addr:
                break
            addr = next_addr
    finally:
        k32.CloseHandle(h)
    return total


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python tools/verify_shred.py <MARKER_STRING> [exe_name]")
        return 2
    marker = sys.argv[1]
    exe = sys.argv[2] if len(sys.argv) >= 3 else "passage-burner.exe"
    pids = find_pids(exe)
    if not pids:
        print(f"No running {exe} process found.")
        return 1
    needles = [marker.encode("utf-8"), marker.encode("utf-16le")]
    grand = 0
    for pid in pids:
        hits = count_in_process(pid, needles)
        print(f"{exe} PID {pid}: {hits} copies of marker in process RAM")
        grand += hits
    print(f"TOTAL: {grand} copies")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
