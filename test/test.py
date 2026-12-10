# SPDX-License-Identifier: Apache-2.0
import random
import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ClockCycles


def mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ (0x11B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return r


def sub(x):
    i = next((y for y in range(256) if mul(x, y) == 1), 0)
    r = 0x63
    for n in range(5):
        r ^= ((i << n) | (i >> (8 - n))) & 0xFF
    return r


SBOX = [sub(x) for x in range(256)]


def aes_ref(key, pt):
    k, rcon = list(key), 1
    s = [a ^ b for a, b in zip(pt, k)]
    for rnd in range(1, 11):
        t = [SBOX[k[12 + (i + 1) % 4]] for i in range(4)]
        t[0] ^= rcon
        rcon = mul(rcon, 2)
        for i in range(16):
            k[i] ^= t[i] if i < 4 else k[i - 4]
        s = [SBOX[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
        if rnd < 10:
            s = [mul(s[c + r], 2) ^ mul(s[c + (r + 1) % 4], 3)
                 ^ s[c + (r + 2) % 4] ^ s[c + (r + 3) % 4]
                 for c in range(0, 16, 4) for r in range(4)]
        s = [a ^ b for a, b in zip(s, k)]
    return bytes(s)


async def strobe(dut, bit, sel=0):
    dut.uio_in.value = sel << 1
    await ClockCycles(dut.clk, 1)
    dut.uio_in.value = (sel << 1) | (1 << bit)
    await ClockCycles(dut.clk, 4)
    dut.uio_in.value = sel << 1
    await ClockCycles(dut.clk, 4)


async def encrypt(dut, key, pt):
    for sel, block in ((1, key), (0, pt)):
        for byte in block:
            dut.ui_in.value = byte
            await strobe(dut, 0, sel)
    assert int(dut.uo_out.value) == 0, "output must be blanked before DONE"
    await strobe(dut, 2)
    await ClockCycles(dut.clk, 300)
    assert (int(dut.uio_out.value) >> 4) & 3 == 2, "expected DONE=1, BUSY=0"
    out = []
    for _ in range(16):
        out.append(int(dut.uo_out.value))
        await strobe(dut, 3)
    return bytes(out)


@cocotb.test()
async def test_aes128(dut):
    cocotb.start_soon(Clock(dut.clk, 40, unit="ns").start())
    dut.ena.value = 1
    dut.ui_in.value = 0
    dut.uio_in.value = 0
    dut.rst_n.value = 0
    await ClockCycles(dut.clk, 10)
    dut.rst_n.value = 1
    await ClockCycles(dut.clk, 5)

    h = bytes.fromhex
    vectors = [  # FIPS-197 Appendix B and C.1
        ("2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e0370734",
         "3925841d02dc09fbdc118597196a0b32"),
        ("000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff",
         "69c4e0d86a7b0430d8cdb78070b4c55a"),
    ]
    for key, pt, ct in vectors:
        assert aes_ref(h(key), h(pt)) == h(ct)
        assert await encrypt(dut, h(key), h(pt)) == h(ct)

    rng = random.Random(1)
    for _ in range(20):
        key, pt = rng.randbytes(16), rng.randbytes(16)
        assert await encrypt(dut, key, pt) == aes_ref(key, pt)
