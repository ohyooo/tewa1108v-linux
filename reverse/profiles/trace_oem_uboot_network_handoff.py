"""Replay the original U-Boot driver-removal pass used by bootfip."""
import argparse
import json
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X18
from unicorn.arm64_const import UC_ARM64_REG_X19, UC_ARM64_REG_X21

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools" / "ram-boot"))
from dtb_probe import read_blob

BASE = 0x800fe688
ARENA = 0x81000000
STOP = ARENA + 0x8000
ROOT = ARENA + 0x1000
RAW_DRIVERS = {"reset": 0x5e350, "mac": 0x5e3c8, "pie": 0x5e440,
               "dp": 0x5e4b8, "pfe": 0x5e530}
NODE_FOR = {"mac": "/gmac@0", "pie": "/pie@12080000",
            "dp": "/lsw_dp", "pfe": "/lsw_pfe"}
RESET_LEAF = 0x40204
DM_REMOVE = 0x16cb0


def simulate(image, nodes, active, map_reset_bank):
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    u.mem_map(BASE & ~0xfff, 0x90000)
    u.mem_write(BASE, image)
    u.mem_map(ARENA, 0x20000)
    crg = nodes["/crg@10108000"]["reg"]
    bank_base, bank_size = struct.unpack_from(">II", crg, 16)
    assert bank_base == 0x14980000 and bank_size == 0x100
    u.mem_map(bank_base, 0x1000)
    events = []

    def qw(address, value):
        u.mem_write(address, struct.pack("<Q", value))

    def word(address, value):
        u.mem_write(address, struct.pack("<I", value))

    def get_word(address):
        return struct.unpack("<I", u.mem_read(address, 4))[0]

    gd = ARENA + 0x400
    root_driver = ARENA + 0x2000
    uclass = ARENA + 0x2200
    qw(uclass + 8, ARENA + 0x2300)
    qw(gd + 0xa8, ROOT)
    qw(ROOT, root_driver)
    word(ROOT + 0x88, 1)

    devices = {name: ARENA + 0x3000 + n * 0x200
               for n, name in enumerate(RAW_DRIVERS)}
    for name, address in devices.items():
        qw(address, BASE + RAW_DRIVERS[name])
        qw(address + 0x40, uclass)
        for slot in (0x68, 0x70):
            qw(address + slot, address + 0x68)
        word(address + 0x88, int(name in active))
    members = [devices[name] + 0x78 for name in ("mac", "pie", "dp", "pfe")]
    siblings = [ROOT + 0x68, *members]
    for index, address in enumerate(siblings):
        qw(address, siblings[(index + 1) % len(siblings)])
        qw(address + 8, siblings[index - 1])

    crg_pointer_table = ARENA + 0x6000
    qw(0x801700b0, crg_pointer_table)
    if map_reset_bank:
        qw(crg_pointer_table + 2 * 8, bank_base)
    reset_bank_value = ARENA + 0x6800
    word(reset_bank_value, 2)
    qw(devices["reset"] + 0x38, reset_bank_value)
    word(bank_base + 0x28, 0xffffffff)

    reset_specs = {}
    for name, node in NODE_FOR.items():
        if name in ("dp", "pfe"):
            reset_specs[name] = list(struct.iter_unpack(">III", nodes[node].get("resets", b"")))
    assert [bit for _, _, bit in reset_specs["dp"]] == [5, 4, 3, 2]
    assert reset_specs["pfe"] == []
    phandle = struct.unpack(">I", nodes["/reset@2"]["phandle"])[0]
    assert all(provider == phandle for provider, _, _ in reset_specs["dp"])

    def return_from_hook(value):
        u.reg_write(UC_ARM64_REG_X0, value & ((1 << 64) - 1))
        u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

    def code(u, address, instruction_size, context):
        offset = address - BASE
        if offset in (0x40700, 0x4051c):
            events.append({"remove": "dp" if offset == 0x40700 else "pfe"})
        elif offset == 0x24c58:
            device = u.reg_read(UC_ARM64_REG_X0)
            name = next(name for name, value in devices.items() if value == device)
            spec = reset_specs[name]
            events.append({"bulk_get": name, "reset_count": len(spec)})
            if not spec:
                return_from_hook(-2)
                return
            reset_list = ARENA + 0x7000
            for index, (_, reg, bit) in enumerate(spec):
                u.mem_write(reset_list + index * 32,
                            struct.pack("<QQQQ", devices["reset"], bit, reg, 0))
            bulk = u.reg_read(UC_ARM64_REG_X1)
            qw(bulk, reset_list)
            word(bulk + 8, len(spec))
            return_from_hook(0)
        elif offset == 0x24ab0:
            raw = u.reg_read(UC_ARM64_REG_X0) & 0xffffffff
            events.append({"provider_rc": raw if raw < (1 << 31) else raw - (1 << 32)})
        elif offset == 0x176dc:
            return_from_hook(0)
        elif offset == RESET_LEAF:
            events.append({"provider": "hi_reset"})

    def access(u, operation, address, width, value, context):
        read = operation == UC_MEM_READ
        if read:
            value = int.from_bytes(u.mem_read(address, width), "little")
        events.append({"read" if read else "write": hex(address), "value": hex(value)})

    for offset in (0x40700, 0x4051c, 0x24c58, 0x24ab0, 0x176dc, RESET_LEAF):
        u.hook_add(UC_HOOK_CODE, code, begin=BASE + offset, end=BASE + offset)
    u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access,
               begin=bank_base, end=bank_base + bank_size - 1)
    u.reg_write(UC_ARM64_REG_X18, gd)
    u.reg_write(UC_ARM64_REG_X0, 0x600)
    u.reg_write(UC_ARM64_REG_LR, STOP)
    u.reg_write(UC_ARM64_REG_SP, ARENA + 0x1f000)
    u.emu_start(BASE + DM_REMOVE, STOP, count=10000)
    assert u.reg_read(UC_ARM64_REG_PC) == STOP
    return {"events": events, "outer_rc": u.reg_read(UC_ARM64_REG_X0),
            "reset_reg": hex(get_word(bank_base + 0x28)),
            "active_after": [name for name in active if get_word(devices[name] + 0x88) & 1]}


def simulate_tftp_completion(image, nodes):
    """Enter the successful TFTP state branch and execute the stop callbacks."""
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    u.mem_map(BASE & ~0xfff, 0x90000)
    u.mem_write(BASE, image)
    u.mem_map(ARENA, 0x20000)
    mac_node = nodes["/gemac@14400000"]
    mac_io = struct.unpack_from(">I", mac_node["reg"])[0]
    pie_io = struct.unpack_from(">I", nodes["/pie@12080000"]["reg"])[0]
    assert (mac_io, pie_io) == (0x14400000, 0x12080000)
    u.mem_map(mac_io, 0x1000)
    u.mem_map(pie_io, 0x10000)
    events = []

    def put(address, value, width=8):
        u.mem_write(address, value.to_bytes(width, "little"))

    def get(address, width):
        return int.from_bytes(u.mem_read(address, width), "little")

    pie = ARENA + 0x1000
    mac = ARENA + 0x2000
    mac_record = ARENA + 0x2400
    pie_driver = ARENA + 0x3000
    pie_priv = ARENA + 0x3400
    mac_priv = ARENA + 0x3800
    eth_state = ARENA + 0x4000
    net_list = 0x8015b9d8
    u.mem_write(pie_driver, image[0x5e440:0x5e440 + 0x78])
    put(pie_driver + 0x68, BASE + 0x45130)
    assert get(BASE + 0x45130 + 0x20, 8) == BASE + 0x3da44
    put(pie, pie_driver)
    put(pie + 0x38, pie_priv)
    put(pie + 0x48, eth_state)
    put(eth_state + 4, 1, 1)
    put(pie_priv + 0x20, BASE + 0x3f9c8)
    put(pie_priv + 0x28, pie_io)
    put(pie_priv + 0x30, BASE + 0x45b48)
    assert get(BASE + 0x45b48 + 0x10, 8) == BASE + 0x3ffac
    put(mac + 0x38, mac_priv)
    put(mac_priv, BASE + 0x3e7e0)
    put(mac_priv + 0x38, mac_io)
    put(net_list, mac_record)
    put(mac_record, net_list)
    put(mac_record + 0x10, 4, 4)
    put(mac_record + 0x18, mac)
    put(pie_io + 0x3200, 0x2001, 4)
    put(mac_io + 0x1c, 3, 4)

    leaves = {0x3360c: "eth_halt", 0x3da44: "stop_ops",
              0x3e7e0: "mac_config", 0x3f9c8: "pie_disable",
              0x3ffac: "pie_v300_rx_enable"}

    def code(u, address, size, context):
        offset = address - BASE
        if offset in leaves:
            events.append({"call": leaves[offset]})
        elif offset == 0x34bb8:
            number_of_bytes = u.reg_read(UC_ARM64_REG_X21) + 0xea8
            put(number_of_bytes, 4096, 4)
        elif offset in (0x332bc, 0x31e70, 0x24da0):
            u.reg_write(UC_ARM64_REG_X0, pie if offset == 0x332bc else 0)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

    def access(u, operation, address, size, value, context):
        is_read = operation == UC_MEM_READ
        value = get(address, size) if is_read else value
        events.append({"read" if is_read else "write": hex(address), "value": hex(value)})

    for offset in set(leaves) | {0x34bb8, 0x332bc, 0x31e70, 0x24da0}:
        u.hook_add(UC_HOOK_CODE, code, begin=BASE + offset, end=BASE + offset)
    for address, size in ((mac_io, 0x1000), (pie_io, 0x10000)):
        u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access,
                   begin=address, end=address + size - 1)
    u.reg_write(UC_ARM64_REG_SP, ARENA + 0x1f000)
    u.reg_write(UC_ARM64_REG_X19, 3)
    u.emu_start(BASE + 0x34bb0, BASE + 0x34aec, count=10000)
    assert u.reg_read(UC_ARM64_REG_PC) == BASE + 0x34aec
    assert [event for event in events if "call" not in event] == [
        {"write": "0x1440001c", "value": "0x0"},
        {"read": "0x12083200", "value": "0x2001"},
        {"write": "0x12083200", "value": "0x2000"},
    ]
    assert get(eth_state + 4, 1) == 0 and get(eth_state, 4) == 1
    return {"scope": "TFTP success branch, modeled current Ethernet and MAC list",
            "intercepts": ["current Ethernet selection", "logging", "environment update"],
            "events": events}



def trace(raw):
    _, _, nodes = read_blob(raw, 0x67980)
    image = raw.rstrip(b"\xff")
    assert struct.unpack_from("<Q", image, 0x5d4b0 + 24)[0] == BASE + 0x37edc
    mask_arg, branch = struct.unpack_from("<II", image, 0x38d84)
    assert mask_arg == 0x5280c000
    assert branch == 0x94000000 | (((DM_REMOVE - 0x38d88) // 4) & 0x3ffffff)
    flags = {name: struct.unpack_from("<I", image, offset + 0x70)[0] for name, offset in RAW_DRIVERS.items()}
    assert flags == {"reset": 0, "mac": 0, "pie": 0, "dp": 0x200, "pfe": 0x200}
    devices = ("mac", "pie", "dp", "pfe")
    success = simulate(image, nodes, devices, True)
    failure = simulate(image, nodes, devices, False)
    inactive = simulate(image, nodes, ("mac", "pie"), True)
    assert [event["remove"] for event in success["events"] if "remove" in event] == ["dp", "pfe"]
    assert [event["value"] for event in success["events"] if "write" in event] == [
        "0xffffffdf", "0xffffffcf", "0xffffffc7", "0xffffffc3"]
    assert success["active_after"] == ["mac", "pie"]
    assert [event["provider_rc"] for event in failure["events"] if "provider_rc" in event] == [-22]
    assert len(inactive["events"]) == 0
    assert success["outer_rc"] == failure["outer_rc"] == inactive["outer_rc"] == 0
    return {"scope": "Native remove pass with stock drivers and FDT reset tuples, modeled DM state",
              "intercepts": ["FDT bulk reset lookup", "DM software resource free"],
              "driver_flags": flags, "active": success, "reset_mapping_error": failure,
              "dp_pfe_inactive": inactive,
              "tftp_completion": simulate_tftp_completion(image, nodes)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uboot", type=Path, required=True,
                        help="One original unmodified NAND U-Boot partition")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = trace(args.uboot.read_bytes())
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("OEM_UBOOT_NETWORK_HANDOFF_TRACE_PASS")
