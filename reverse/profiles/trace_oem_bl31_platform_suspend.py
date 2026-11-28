"""Replay the stock BL31 platform selection and non-GIC suspend callbacks."""
import argparse
import json
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools" / "ram-boot"))
from dtb_probe import read_blob

LINK = 0x8e400000
STOP = LINK + 0x1f000
FDT = 0x82000000
STACK = 0x83000000
RESUME = 0x80400000


def trace(image, dtb):
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    u.mem_map(LINK, 0x20000)
    u.mem_write(LINK, image)
    u.mem_map(FDT, (len(dtb) + 0xfff) & ~0xfff)
    u.mem_write(FDT, dtb)
    u.mem_map(STACK, 0x20000)

    events = []
    mapped = set()
    selected_leaves = {
        0x3f50, 0x3f68, 0x3f9c, 0x40ec, 0x4188, 0x41a4, 0x41b4, 0x41c4,
        0x41dc, 0x42f4, 0x4320, 0x4360,
    }
    gic = {0x49a0, 0x49b4, 0x49c8, 0x4a08}

    def qword(offset):
        return struct.unpack("<Q", u.mem_read(LINK + offset, 8))[0]

    def add_mapping(base, size):
        for page in range(base & ~0xfff, (base + size + 0xfff) & ~0xfff, 0x1000):
            if page not in mapped:
                u.mem_map(page, 0x1000)
                mapped.add(page)

    def hook_code(u, address, size, data):
        offset = address - LINK
        if offset in selected_leaves:
            events.append({"enter": hex(offset)})
        if offset == 0x62a4:
            base = u.reg_read(UC_ARM64_REG_X0)
            assert 0x10000000 <= base < 0x70000000, hex(base)
            size = u.reg_read(UC_ARM64_REG_X2)
            assert 0 < size <= 0x200000, hex(size)
            add_mapping(base, size)
            events.append({"native_map_request": hex(base), "size": size})
        elif offset in gic:
            events.append({"gic_wrapper_intercepted": hex(offset)})
        elif offset == 0x7ff4:
            raise ValueError("BL31 reached its panic path")
        elif offset != 0x591c:
            return
        u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

    def hook_memory(u, access, address, size, value, data):
        if address & ~0xfff not in mapped:
            return
        read = access == UC_MEM_READ
        value = int.from_bytes(u.mem_read(address, size), "little") if read else value
        events.append({"access": "read" if read else "write", "address": hex(address),
                       "bytes": size, "value": hex(value)})

    def call(offset, x0=0, x1=0):
        u.reg_write(UC_ARM64_REG_SP, STACK + 0x1f000)
        u.reg_write(UC_ARM64_REG_LR, STOP)
        u.reg_write(UC_ARM64_REG_X0, x0)
        u.reg_write(UC_ARM64_REG_X1, x1)
        u.emu_start(LINK + offset, STOP, count=24000000)
        assert u.reg_read(UC_ARM64_REG_PC) == STOP, (hex(offset), hex(u.reg_read(UC_ARM64_REG_PC) - LINK), events[-10:])
        return u.reg_read(UC_ARM64_REG_X0)

    for offset in selected_leaves | gic | {0x62a4, 0x7ff4, 0x591c}:
        u.hook_add(UC_HOOK_CODE, hook_code, begin=LINK + offset, end=LINK + offset)
    u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, hook_memory)
    call(0x5228, FDT)
    call(0x4dd8)
    assert qword(0x10540) == LINK + 0x10548
    provider_offsets = [qword(0x10548 + slot * 8) - LINK for slot in range(5)]
    assert provider_offsets == [0x9878, 0x98b0, 0x98c0, 0x98e0, 0x9928]
    for offset in provider_offsets:
        call(qword(offset) - LINK)

    root_cell = STACK + 0x100
    call(0x5650, RESUME, root_cell)
    ops = struct.unpack("<Q", u.mem_read(root_cell, 8))[0] - LINK
    assert ops == 0x9ab0
    phases = {"bind": list(events)}
    for phase, index in (("suspend", 4), ("resume", 7)):
        events.clear()
        call(qword(ops + index * 8) - LINK)
        phases[phase] = list(events)

    mmio = {int(event["address"], 16) for phase in phases.values()
            for event in phase if "address" in event}
    assert mmio == {
        0x10100000, 0x10100230, 0x10108230, 0x1010c20c, 0x1012800c,
        0x11200100, 0x11200110, *range(0x10113648, 0x10113664, 4),
    }
    return {"scope": "Stock code with DTB, simulated peripheral state, logging, xlat and GIC intercepts",
            "provider_offsets": [hex(offset) for offset in provider_offsets], "phases": phases}



def split_kernel_partition(raw):
    # Read the stock FIP table and the FDT appended to the BL33 payload.
    # This examines the container layout only.
    assert raw[:4] == b"ytcs"
    header_size, fip_size, digest_size = struct.unpack_from("<III", raw, 4)
    assert (header_size, digest_size) == (16, 32)
    start = header_size + digest_size
    fip = raw[start:start + fip_size]
    assert len(fip) == fip_size and fip[:4] == b"\x01\x00\x64\xaa"
    bl31_uuid = bytes.fromhex("47d4086d4cfe98469b952950cbbd5a00")
    bl33_uuid = bytes.fromhex("d6d0eea7fcead54b97829934f234b6e4")
    entries = {}
    for cursor in range(16, 16 + 16 * 40, 40):
        uuid = fip[cursor:cursor + 16]
        if not any(uuid):
            break
        offset, size = struct.unpack_from("<QQ", fip, cursor + 16)
        assert len(fip) >= offset + size > offset
        entries[uuid] = fip[offset:offset + size]
    bl33 = entries[bl33_uuid]
    assert bl33[:4] == b"\x27\x05\x19\x56"
    size, = struct.unpack_from(">I", bl33, 12)
    dtb, _, _ = read_blob(bl33, 64 + size)
    return entries[bl31_uuid], dtb


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True,
                        help="One original unmodified NAND kernel partition")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = trace(*split_kernel_partition(args.kernel.read_bytes()))
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("OEM_BL31_PLATFORM_SUSPEND_TRACE_PASS")
