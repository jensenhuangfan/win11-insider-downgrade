"""Dynamic x64 patcher for Windows Setup's setupcompat.dll HostIsNewer check.

On Windows 11 24H2/25H2/26H2+, Windows Setup checks the real running OS build
via ntdll!RtlGetVersion inside ConX::Compatibility::CSystemAbstraction::HostIsNewer
rather than relying on registry CurrentBuild strings. When downgrading from a
higher Insider Preview build (e.g., Dev/Canary) to a retail ISO, this triggers
Setup_HostIsNewer (HardBlock) and disables "Keep personal files and apps".

This script locates HostIsNewer dynamically via PE exception metadata (.pdata),
string references, and Capstone x86-64 disassembly (without hardcoded offsets),
and neutralizes the internal CompareOSVersion call so HostIsNewer reports that
the host OS is not newer than the target media.
"""

from __future__ import annotations

import argparse
import dataclasses
import os
import shutil
import stat
import sys
from pathlib import Path
from typing import Iterable, Optional

import capstone
import pefile

HOST_NOT_NEWER_STR = b"Host is not newer than target."
HOST_IS_NEWER_STR = b"Host is newer than target."
PATCH_BYTES = bytes.fromhex("31c0909090")  # xor eax, eax; nop; nop; nop


@dataclasses.dataclass
class PatchSite:
    """Resolved location of the CompareOSVersion call inside HostIsNewer."""

    func_begin_rva: int
    func_end_rva: int
    call_rva: int
    call_file_offset: int
    call_target_rva: int
    original_bytes: bytes
    already_patched: bool
    disassembly_window: list[str]


def _resolve_target_dll(target: Path) -> Path:
    if target.is_dir():
        for rel in (Path("sources") / "setupcompat.dll", Path("Sources") / "setupcompat.dll", Path("setupcompat.dll")):
            candidate = target / rel
            if candidate.is_file():
                return candidate
        raise FileNotFoundError(f"Could not find setupcompat.dll under directory: {target}")
    if not target.is_file():
        raise FileNotFoundError(f"Target file does not exist: {target}")
    return target


def _find_all_rvas(pe: pefile.PE, data: bytes, needle: bytes) -> list[int]:
    rvas: list[int] = []
    pos = 0
    while True:
        idx = data.find(needle, pos)
        if idx == -1:
            break
        try:
            rvas.append(pe.get_rva_from_offset(idx))
        except pefile.PEFormatError:
            pass
        pos = idx + 1
    return rvas


def _find_enclosing_function(pe: pefile.PE, rva: int) -> tuple[int, int]:
    if not hasattr(pe, "DIRECTORY_ENTRY_EXCEPTION"):
        raise RuntimeError("PE has no .pdata exception directory; cannot determine function bounds.")
    for entry in pe.DIRECTORY_ENTRY_EXCEPTION:
        begin = entry.struct.BeginAddress
        end = entry.struct.EndAddress
        if begin <= rva < end:
            return begin, end
    raise RuntimeError(f"Could not find enclosing RUNTIME_FUNCTION for RVA 0x{rva:x}.")


def _find_rip_lea_rvas(
    md: capstone.Cs,
    pe: pefile.PE,
    data: bytes,
    base: int,
    target_rvas: Iterable[int],
) -> list[int]:
    targets = set(target_rvas)
    hits: list[int] = []
    for sec in pe.sections:
        if not (sec.Characteristics & 0x20000000):  # IMAGE_SCN_MEM_EXECUTE
            continue
        code = data[sec.PointerToRawData : sec.PointerToRawData + sec.SizeOfRawData]
        for insn in md.disasm(code, base + sec.VirtualAddress):
            if insn.mnemonic != "lea":
                continue
            for op in insn.operands:
                if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                    ref_rva = (insn.address + insn.size + op.mem.disp) - base
                    if ref_rva in targets:
                        hits.append(insn.address - base)
    return hits


def _format_window(insns: list[capstone.CsInsn], base: int, center_idx: int) -> list[str]:
    start = max(0, center_idx - 3)
    end = min(len(insns), center_idx + 7)
    return [
        f"  0x{ins.address - base:05x}: {ins.bytes.hex():<16} {ins.mnemonic:<8} {ins.op_str}"
        for ins in insns[start:end]
    ]


def locate_patch_site(pe: pefile.PE, data: bytes) -> PatchSite:
    """Dynamically locate the CompareOSVersion call inside HostIsNewer."""
    if pe.FILE_HEADER.Machine != 0x8664:
        raise RuntimeError(f"Expected x64 PE (0x8664), got 0x{pe.FILE_HEADER.Machine:x}")

    base = pe.OPTIONAL_HEADER.ImageBase
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    not_newer_str_rvas = _find_all_rvas(pe, data, HOST_NOT_NEWER_STR)
    is_newer_str_rvas = _find_all_rvas(pe, data, HOST_IS_NEWER_STR)
    if not not_newer_str_rvas or not is_newer_str_rvas:
        raise RuntimeError("Could not locate HostIsNewer log strings in setupcompat.dll.")

    # Match full string starts as well as tail offsets (LEA points to the start of the string).
    def expand_string_starts(rvas: list[int]) -> set[int]:
        expanded = set()
        for rva in rvas:
            off = pe.get_offset_from_rva(rva)
            back = off
            while back > 0 and data[back - 1] != 0:
                back -= 1
            expanded.add(pe.get_rva_from_offset(back))
            expanded.add(rva)
        return expanded

    not_newer_starts = expand_string_starts(not_newer_str_rvas)
    is_newer_starts = expand_string_starts(is_newer_str_rvas)

    not_newer_leas = _find_rip_lea_rvas(md, pe, data, base, not_newer_starts)
    is_newer_leas = _find_rip_lea_rvas(md, pe, data, base, is_newer_starts)

    if not not_newer_leas or not is_newer_leas:
        raise RuntimeError("Could not find RIP-relative references to HostIsNewer log strings.")

    # Find the function that references both strings.
    candidate_fn: Optional[tuple[int, int, int, int]] = None
    for nn_lea in not_newer_leas:
        fn_begin, fn_end = _find_enclosing_function(pe, nn_lea)
        for in_lea in is_newer_leas:
            if fn_begin <= in_lea < fn_end:
                candidate_fn = (fn_begin, fn_end, nn_lea, in_lea)
                break
        if candidate_fn:
            break

    if not candidate_fn:
        raise RuntimeError("Could not locate a single function containing both HostIsNewer log branches.")

    fn_begin, fn_end, nn_lea_rva, _ = candidate_fn
    fn_off = pe.get_offset_from_rva(fn_begin)
    insns = list(md.disasm(data[fn_off : fn_off + (fn_end - fn_begin)], base + fn_begin))

    # Locate the `je` instruction that jumps to the block right above nn_lea_rva,
    # or the `test eax, eax` immediately preceding that `je`.
    nn_idx: Optional[int] = None
    for idx, ins in enumerate(insns):
        if (ins.address - base) == nn_lea_rva:
            nn_idx = idx
            break
    if nn_idx is None:
        raise RuntimeError("Disassembly alignment failed inside HostIsNewer.")

    # Find `je <target>` where target lies in the HostNotNewer logging block (within ~0x30 before nn_lea_rva).
    branch_idx: Optional[int] = None
    for idx in range(nn_idx):
        ins = insns[idx]
        if ins.mnemonic == "je" and ins.operands and ins.operands[0].type == capstone.x86.X86_OP_IMM:
            target_rva = ins.operands[0].imm - base
            if (nn_lea_rva - 0x40) <= target_rva <= nn_lea_rva:
                # Verify there is a `test eax, eax` (or `test` on EAX) shortly before this `je`.
                window_back = insns[max(0, idx - 4) : idx]
                if any(w.mnemonic == "test" and "eax, eax" in w.op_str for w in window_back):
                    branch_idx = idx
                    break

    if branch_idx is None:
        raise RuntimeError(
            f"Could not find `test eax, eax; je <HostNotNewer>` guard inside HostIsNewer (0x{fn_begin:x}..0x{fn_end:x})."
        )

    # Walk backward from branch_idx to find either:
    #  - unpatched: 5-byte `call rel32` (0xE8) followed by `mov dword ptr [...], eax`
    #  - already patched: `xor eax, eax; nop; nop; nop` followed by `mov dword ptr [...], eax`
    search_start = max(0, branch_idx - 12)
    for idx in range(branch_idx - 1, search_start - 1, -1):
        ins = insns[idx]
        if ins.mnemonic == "call" and ins.size == 5 and ins.bytes[0] == 0xE8:
            # Ensure the call result in eax is stored to *pbHostIsNewer right after.
            after = insns[idx + 1 : min(len(insns), idx + 4)]
            if any(a.mnemonic == "mov" and a.op_str.endswith(", eax") for a in after):
                call_rva = ins.address - base
                call_target_rva = ins.operands[0].imm - base
                return PatchSite(
                    func_begin_rva=fn_begin,
                    func_end_rva=fn_end,
                    call_rva=call_rva,
                    call_file_offset=pe.get_offset_from_rva(call_rva),
                    call_target_rva=call_target_rva,
                    original_bytes=bytes(ins.bytes),
                    already_patched=False,
                    disassembly_window=_format_window(insns, base, idx),
                )

        if ins.mnemonic == "xor" and ins.op_str == "eax, eax" and idx + 3 < len(insns):
            if (
                insns[idx + 1].mnemonic == "nop"
                and insns[idx + 2].mnemonic == "nop"
                and insns[idx + 3].mnemonic == "nop"
            ):
                patch_rva = ins.address - base
                return PatchSite(
                    func_begin_rva=fn_begin,
                    func_end_rva=fn_end,
                    call_rva=patch_rva,
                    call_file_offset=pe.get_offset_from_rva(patch_rva),
                    call_target_rva=0,
                    original_bytes=bytes(ins.bytes) + b"\x90\x90\x90",
                    already_patched=True,
                    disassembly_window=_format_window(insns, base, idx),
                )

    raise RuntimeError(
        f"Could not find 5-byte CompareOSVersion call before branch at 0x{insns[branch_idx].address - base:x}."
    )


def patch_dll(dll_path: Path, backup_path: Optional[Path], no_backup: bool) -> int:
    os.chmod(dll_path, stat.S_IWRITE | stat.S_IREAD)
    pe = pefile.PE(str(dll_path))
    with open(dll_path, "rb") as f:
        raw = bytearray(f.read())

    try:
        site = locate_patch_site(pe, bytes(raw))
    finally:
        pe.close()

    print(f"Target DLL: {dll_path}")
    print(f"HostIsNewer function: 0x{site.func_begin_rva:05x}..0x{site.func_end_rva:05x}")

    if site.already_patched:
        print(f"Already patched at RVA 0x{site.call_rva:05x} (xor eax, eax; nop x3).")
        for line in site.disassembly_window:
            print(line)
        return 0

    if not no_backup:
        bak = backup_path or Path(f"{dll_path}.orig")
        if not bak.exists():
            shutil.copy2(dll_path, bak)
            print(f"Saved backup: {bak}")
        else:
            print(f"Existing backup preserved: {bak}")

    print(f"Before patch (RVA 0x{site.call_rva:05x}, file offset 0x{site.call_file_offset:05x}):")
    for line in site.disassembly_window:
        print(line)

    raw[site.call_file_offset : site.call_file_offset + 5] = PATCH_BYTES
    with open(dll_path, "wb") as f:
        f.write(raw)

    pe2 = pefile.PE(str(dll_path))
    pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
    pe2.write(str(dll_path))
    pe2.close()

    pe_verify = pefile.PE(str(dll_path))
    with open(dll_path, "rb") as f:
        verified_raw = f.read()
    try:
        site_after = locate_patch_site(pe_verify, verified_raw)
        checksum_ok = pe_verify.verify_checksum()
        checksum_val = pe_verify.OPTIONAL_HEADER.CheckSum
    finally:
        pe_verify.close()

    if not site_after.already_patched or not checksum_ok:
        raise RuntimeError(
            f"Post-patch verification failed (patched={site_after.already_patched}, checksum_ok={checksum_ok})."
        )

    print(f"After patch (PE CheckSum=0x{checksum_val:08x}, valid={checksum_ok}):")
    for line in site_after.disassembly_window:
        print(line)
    return 0


def check_dll(dll_path: Path) -> int:
    pe = pefile.PE(str(dll_path))
    with open(dll_path, "rb") as f:
        raw = f.read()
    try:
        site = locate_patch_site(pe, raw)
        checksum_ok = pe.verify_checksum()
        checksum_val = pe.OPTIONAL_HEADER.CheckSum
    finally:
        pe.close()

    state = "PATCHED" if site.already_patched else "UNPATCHED (ready to patch)"
    print(f"Target DLL: {dll_path}")
    print(f"Status: {state}")
    print(f"HostIsNewer function: 0x{site.func_begin_rva:05x}..0x{site.func_end_rva:05x}")
    print(f"Patch site RVA: 0x{site.call_rva:05x} (file offset 0x{site.call_file_offset:05x})")
    print(f"PE CheckSum: 0x{checksum_val:08x} (valid={checksum_ok})")
    print("Disassembly:")
    for line in site.disassembly_window:
        print(line)
    return 0


def restore_dll(dll_path: Path, backup_path: Optional[Path]) -> int:
    bak = backup_path or Path(f"{dll_path}.orig")
    if not bak.is_file():
        raise FileNotFoundError(f"Backup file not found: {bak}")
    os.chmod(dll_path, stat.S_IWRITE | stat.S_IREAD)
    shutil.copy2(bak, dll_path)
    print(f"Restored {dll_path} from {bak}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Dynamically patch setupcompat.dll HostIsNewer check to allow Windows 11 Insider -> Retail in-place downgrade."
    )
    parser.add_argument(
        "--target",
        required=True,
        type=Path,
        help="Path to setupcompat.dll or root directory of extracted Windows 11 ISO.",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Inspect DLL and print patch target without modifying.")
    mode.add_argument("--patch", action="store_true", help="Patch setupcompat.dll in place and update PE CheckSum.")
    mode.add_argument("--restore", action="store_true", help="Restore setupcompat.dll from .orig backup.")
    parser.add_argument("--backup-path", type=Path, default=None, help="Custom path for .orig backup.")
    parser.add_argument("--no-backup", action="store_true", help="Do not create a .orig backup when patching.")
    args = parser.parse_args()

    dll_path = _resolve_target_dll(args.target)
    if args.check:
        return check_dll(dll_path)
    if args.restore:
        return restore_dll(dll_path, args.backup_path)
    return patch_dll(dll_path, args.backup_path, args.no_backup)


if __name__ == "__main__":
    sys.exit(main())
