"""Trace the OEM v300 exit and both ring free paths in an ARM32 MMIO model."""
import argparse
import json
import struct
from pathlib import Path

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                               UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                               UC_ARM_REG_R5, UC_ARM_REG_SP)
from trace_oem_pie_v300_init import load_module


def trace(path):
    machine, symbols, imports = load_module(path)
    entries = {
        name: symbols[name, offset]
        for name, offset in (
            ("hi_pie_get_hw_ctrl_v300", 0x2a34),
            ("hi_pie_drv_exit", 0x495c),
            ("hi_pie_drv_rx_exit", 0x3f60),
            ("hi_pie_drv_rx_release_res", 0x3eb4),
            ("hi_pie_drv_tx_exit", 0x38d4),
        )
    }
    sentinel = 0x4ff000
    mmio = 0xa00000
    events = []
    state_address = None
    ring_order = 5
    channel_count = 8

    def run(name):
        machine.reg_write(UC_ARM_REG_SP, 0x8ff000)
        machine.reg_write(UC_ARM_REG_LR, sentinel)
        machine.emu_start(entries[name], sentinel, count=20000)
        assert machine.reg_read(UC_ARM_REG_PC) == sentinel, name

    def write32(address, value):
        machine.mem_write(address, struct.pack("<I", value))

    run("hi_pie_get_hw_ctrl_v300")
    ops = machine.reg_read(UC_ARM_REG_R0)
    rx_width, tx_width = struct.unpack("<II", machine.mem_read(ops, 8))
    assert (rx_width, tx_width) == (32, 32)
    machine.mem_map(mmio, 0x10000)
    write32(mmio + 0x3200, 0x2001)
    for channel in range(channel_count):
        # Nonempty modeled TX/RX register state is left unchanged by teardown
        for base in (0x2000, 0x3000):
            write32(mmio + base + 16 * channel + 8, 0x1a)
            write32(mmio + base + 16 * channel + 12, 0x07)

    def seed_exit_state(state):
        controller = 0x880000
        write32(state, controller)
        write32(controller, mmio)
        write32(controller + 8, 0x880100)
        machine.mem_write(state + 4, bytes((channel_count, channel_count)))
        write32(state + 0x588, ops)
        for ch in range(channel_count):
            ring = state + ch * 44
            for shift, cpu_addr, dma_addr in ((0x18, 0x890000, 0x81000000),
                                             (0x2d8, 0x8a0000, 0x82000000)):
                write32(ring + shift, cpu_addr + (ch << 12))
                write32(ring + shift + 4, cpu_addr + 0x100 + (ch << 12))
                write32(ring + shift + 8, dma_addr + (ch << 16))
                machine.mem_write(ring + shift + 24, struct.pack("<H", ring_order))

    external = {address: name for name, address in imports.items()}
    entry = entries["hi_pie_drv_exit"]
    calls = {entries[name]: name for name in ("hi_pie_drv_rx_exit", "hi_pie_drv_tx_exit",
                                               "hi_pie_drv_rx_release_res")}

    def on_code(machine, address, size, context):
        nonlocal state_address
        if address == entry + 0x0c:
            state_address = machine.reg_read(UC_ARM_REG_R5)
            seed_exit_state(state_address)
        if address in calls:
            events.append({"local": calls[address]})
        name = external.get(address)
        if name is None:
            return
        assert name in ("arm_heavy_mb", "dma_free_attrs", "kfree"), name
        registers = [machine.reg_read(reg) for reg in
                     (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
        events.append({"external": name, "args": registers})
        machine.reg_write(UC_ARM_REG_R0, 0)
        machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))

    def on_mmio(machine, access, address, size, value, context):
        if not mmio <= address < mmio + 0x10000:
            return
        reading = access == UC_MEM_READ
        actual = int.from_bytes(machine.mem_read(address, size), "little") if reading else value
        events.append({"access": "read" if reading else "write",
                       "offset": f"{address - mmio:#06x}", "value": actual})

    machine.hook_add(UC_HOOK_CODE, on_code)
    machine.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_mmio)
    run("hi_pie_drv_exit")
    io = [event for event in events if "access" in event]
    frees = [event["args"] for event in events if event.get("external") == "dma_free_attrs"]
    assert len(frees) == channel_count, frees
    assert [args[1] for args in frees] == [rx_width << ring_order] * channel_count
    assert [args[3] for args in frees] == [0x81000000 + (ch << 16) for ch in range(channel_count)]
    assert [struct.unpack("<I", machine.mem_read(state_address + ch * 44 + 0x1c, 4))[0]
            for ch in range(channel_count)] == [0] * channel_count
    assert [struct.unpack("<I", machine.mem_read(state_address + ch * 44 + 0x2dc, 4))[0]
            for ch in range(channel_count)] == [0x8a0100 + (ch << 12) for ch in range(channel_count)]
    assert sum(event.get("external") == "kfree" for event in events) == 2 * channel_count
    assert io[:2] == [{"access": "read", "offset": "0x3200", "value": 0x2001},
                      {"access": "write", "offset": "0x3200", "value": 0x2000}]
    assert io[2:] == [{"access": "write", "offset": f"{0x400 + 4 * ch:#06x}", "value": 1}
                      for ch in range(channel_count)]
    first_free = next(index for index, event in enumerate(events)
                      if event.get("external") == "dma_free_attrs")
    assert all("access" not in event for event in events[first_free:])
    full_exit = events.copy()
    events.clear()
    # Verify the TX helper's release branch independently with RX bases present.
    seed_exit_state(state_address)
    machine.reg_write(UC_ARM_REG_R0, state_address)
    run("hi_pie_drv_tx_exit")
    tx_frees = [event["args"] for event in events if event.get("external") == "dma_free_attrs"]
    assert [args[1] for args in tx_frees] == [tx_width << ring_order] * channel_count
    assert [args[3] for args in tx_frees] == [0x82000000 + (ch << 16) for ch in range(channel_count)]
    assert not any("access" in event for event in events)
    report = {"scope": "Native module instructions with simulated MMIO and intercepted Linux API calls",
              "channels": channel_count, "full_exit_events": full_exit, "full_exit_rx_ring_frees": len(frees),
              "full_exit_tx_ring_frees": 0, "isolated_tx_exit_ring_frees": len(tx_frees),
              "isolated_tx_exit_events": events,
              "stop_ack_or_ownership_transfer_proven": False}
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--module", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = trace(args.module)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("OEM_V300_PIE_TEARDOWN_TRACE_PASS")
