"""Small defensive PE (Windows executable) parser: headers, sections, imports.

Pure Python, bounds-checked, never executes or maps the file. Supports PE32 and PE32+,
imports by name and by ordinal. Malformed structures raise PEFormatError.
"""

from __future__ import annotations

import math
import struct
from collections import Counter
from dataclasses import dataclass, field

MACHINES = {0x14C: "x86", 0x8664: "x64", 0x1C0: "ARM", 0xAA64: "ARM64", 0x200: "IA64"}
SUBSYSTEMS = {1: "native", 2: "windows_gui", 3: "windows_console", 9: "windows_ce", 10: "efi_application"}
SCN_EXEC, SCN_WRITE = 0x20000000, 0x80000000


class PEFormatError(ValueError):
    pass


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return max(0.0, -sum(c / n * math.log2(c / n) for c in counts.values()))


@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int
    entropy: float

    @property
    def writable_executable(self) -> bool:
        return bool(self.characteristics & SCN_EXEC and self.characteristics & SCN_WRITE)


@dataclass
class PEInfo:
    machine: str
    is_64: bool
    is_dll: bool
    timestamp: int
    subsystem: str
    entry_point: int
    sections: list[Section] = field(default_factory=list)
    imports: dict[str, list[str]] = field(default_factory=dict)
    has_signature: bool = False
    warnings: list[str] = field(default_factory=list)


def _u(fmt: str, data: bytes, off: int):
    size = struct.calcsize(fmt)
    if off < 0 or off + size > len(data):
        raise PEFormatError(f"structure at 0x{off:x} runs past end of file")
    return struct.unpack_from(fmt, data, off)


def parse_pe(data: bytes, max_imports: int = 5000) -> PEInfo:
    if data[:2] != b"MZ":
        raise PEFormatError("missing MZ signature")
    (e_lfanew,) = _u("<I", data, 0x3C)
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise PEFormatError("missing PE signature")
    coff = e_lfanew + 4
    machine, nsec, ts, _, _, opt_size, chars = _u("<HHIIIHH", data, coff)
    opt = coff + 20
    (magic,) = _u("<H", data, opt)
    if magic not in (0x10B, 0x20B):
        raise PEFormatError(f"unknown optional header magic 0x{magic:x}")
    is64 = magic == 0x20B
    (entry,) = _u("<I", data, opt + 16)
    (subsystem,) = _u("<H", data, opt + 68)
    dd_off = opt + (112 if is64 else 96)
    (n_dirs,) = _u("<I", data, dd_off - 4)
    dirs = [_u("<II", data, dd_off + 8 * i) for i in range(min(n_dirs, 16))]
    info = PEInfo(MACHINES.get(machine, f"0x{machine:x}"), is64, bool(chars & 0x2000), ts,
                  SUBSYSTEMS.get(subsystem, str(subsystem)), entry)
    sec_off = opt + opt_size
    for i in range(min(nsec, 96)):
        name, vsize, va, rsize, rptr, _, _, _, _, schars = _u("<8sIIIIIIHHI", data, sec_off + 40 * i)
        raw = data[rptr:rptr + rsize] if rptr < len(data) else b""
        if rptr + rsize > len(data):
            info.warnings.append(f"section {i} raw data extends past end of file")
        info.sections.append(Section(name.rstrip(b"\x00").decode("latin-1"), va, vsize, rptr, rsize, schars,
                                     round(entropy(raw), 3)))
    if len(dirs) > 4 and dirs[4][1] > 0:
        info.has_signature = True
    if len(dirs) > 1 and dirs[1][0]:
        try:
            info.imports = _imports(data, info, dirs[1][0], max_imports)
        except PEFormatError as exc:
            info.warnings.append(f"import table unreadable: {exc}")
    return info


def _rva_to_off(info: PEInfo, rva: int) -> int:
    for s in info.sections:
        size = max(s.virtual_size, s.raw_size)
        if s.virtual_address <= rva < s.virtual_address + size:
            return s.raw_offset + (rva - s.virtual_address)
    raise PEFormatError(f"RVA 0x{rva:x} not inside any section")


def _cstr(data: bytes, off: int, limit: int = 256) -> str:
    end = data.find(b"\x00", off, off + limit)
    if end < 0:
        raise PEFormatError("unterminated string")
    return data[off:end].decode("latin-1")


def _imports(data: bytes, info: PEInfo, rva: int, max_imports: int) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    desc = _rva_to_off(info, rva)
    total = 0
    for _ in range(512):
        oft, _, _, name_rva, ft = _u("<IIIII", data, desc)
        if not (oft or name_rva or ft):
            break
        dll = _cstr(data, _rva_to_off(info, name_rva)).lower()
        thunk = _rva_to_off(info, oft or ft)
        fmt, flag = ("<Q", 1 << 63) if info.is_64 else ("<I", 1 << 31)
        step = struct.calcsize(fmt)
        funcs = out.setdefault(dll, [])
        while total < max_imports:
            (entry,) = _u(fmt, data, thunk)
            if entry == 0:
                break
            if entry & flag:
                funcs.append(f"ordinal_{entry & 0xFFFF}")
            else:
                funcs.append(_cstr(data, _rva_to_off(info, entry & 0x7FFFFFFF) + 2))
            thunk += step
            total += 1
        desc += 20
    return out
