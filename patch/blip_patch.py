"""The blip patch, as a data specification.

Two independent defects share one trigger on the SC3, and both are fixed here.

THE LED HALF: A NON-ATOMIC READ-MODIFY-WRITE
--------------------------------------------
Every GPIO bit change goes through one of two shared leaf helpers, at 0x01206C
(set) and 0x01207C (clear), and both do an unguarded read-modify-write on a port
register.  There are 367 call sites and nothing serialises them, so two tasks
changing different bits of the same port lose one of the two writes.

The panel LEDs hang off a display driver chip on a bit-banged serial link, and
that link is three bits of port 1: 0x100 data, 0x200 clock, 0x400 strobe.  The
codec and converter code writes the same port 1 register, bit 0x800000, through
the same helpers (0x039590, 0x039606, 0x03961C).  Interrupt the codec path
between its read and its write while a display frame is being clocked out and its
write restores the previous state of the clock bit, erasing a clock edge.  Every
following bit then lands in the wrong register inside the driver chip, and the
frame ends with an unconditional display-on command whether or not the data
arrived, so the chip lights whatever it now holds.

The fix wraps both read-modify-writes in a critical section, using the same idiom
the firmware's own RTOS uses for its 48 critical sections (setgie.d then dsb), and
restoring the whole PSW with mtsr instead of unconditionally re-enabling, so it
stays correct when a caller already has interrupts masked.

THE FADER AND GAIN HALF: A SINGLE BAD SAMPLE IS TRUSTED
-------------------------------------------------------
The converter read at 0x0399E4 spins on a done flag with no timeout and no lock,
so when the mode-change handler disables the converter mid-read the fader routine
returns a value belonging to another job.  The quantiser then clamps any
out-of-range reading to 31, which is maximum, so garbage becomes exactly full
scale every time rather than something random.  That drives the fader bar to a
full column and, because the same position sets the microphone's digital gain and
two output attenuators, slams those to maximum for the duration.

The fix is a slew limiter at the point where the quantiser accepts a new reading
(0x026D22).  A reading may move the stored value by at most SLEW counts per
sample, floored at zero.  A garbage jump to full scale therefore becomes a small
step, and because the stored reference always moves TOWARD the target a fast
sweep still arrives.  That last property is the whole reason for choosing a slew
limit: an upper bound on the accepted change, which was the first design, latches
up.  A rejected sample leaves the stored reference untouched, so the next sample
is further away still and is also rejected, and the fader sticks until it is
moved back.

SLEW is 256 counts.  The reading is 12-bit and the quantiser shifts right by 7, so
one displayed step is 128 counts and the limit is two steps per 40 ms sample.  A
full-travel slam therefore takes about 640 ms, and normal movement is unaffected
because it is already well inside the limit.  The existing 101-count deadband
below it is untouched.

WHERE THE CODE LIVES
--------------------
Inside the unreferenced software-serial routine at 0x011E66, which is 190 bytes
long and hosts all 140 bytes of this patch.  It was chosen over the zero gap after
the boot block because its executability is proven rather than inferred: it is
real application code today.  Six independent checks say it is dead.  It has no
callers in the call graph, its address never appears as a word anywhere in the
image in either endianness, it is never built by a movi or a sethi immediate,
nothing branches to it, and it is preceded by a ret rather than falling through
from the code above, which makes it a real function start rather than the tail of
another function.  That last check matters: it eliminated every larger candidate,
all of which turned out to be interior blocks of live functions.

Its entry keeps a bare ret as a guard.  If the deadness analysis is ever wrong,
the caller gets a harmless no-op instead of running this code with the wrong
arguments, and a bare ret is stack safe because the original prologue never runs.
"""

from __future__ import annotations

#: The host function, and how much of it this patch uses.
HOST_ADDR = 0x00011E66
HOST_LEN = 190
BLOCK_LEN = 140

GUARD_ADDR = 0x00011E66     # bare ret, in case the host is not dead after all
GPIO_SET_ADDR = 0x00011E6A
GPIO_CLR_ADDR = 0x00011E92
SLEW_ADDR = 0x00011EBA

#: The stock entry points that become jumps to the replacements.
STOCK_SET_ADDR = 0x0001206C
STOCK_CLR_ADDR = 0x0001207C
STOCK_ENTRY_BYTES = bytes.fromhex("46340010")   # sethi $r3,#0x40010

#: Where the quantiser stores an accepted reading, which becomes a jump to the
#: slew limiter.  The limiter ends by repeating this store and rejoining at
#: QUANT_RESUME.
QUANT_STORE_ADDR = 0x00026D22
QUANT_RESUME_ADDR = 0x00026D2A
QUANT_STORE_BYTES = bytes.fromhex("3e0f6b94")   # addi.gp $r0,#-37996

#: How many counts a fader reading may move per sample.
SLEW = 256

#: The assembled block, from patch/blipfix.s, with its internal branches
#: resolved.  Every instruction was checked by disassembling the built image.
BLOCK_BYTES = bytes.fromhex(
    "4a00782064f200026402004364000008"
    "4634001038218202401088043811820a"
    "64f20003640000094a00782064f20002"
    "64020043640000084634001038218202"
    "401104123811820a64f2000364000009"
    "4a00782050f40100400798074e020005"
    "80cf4800000d50f47f004ef4000444f0"
    "000040033c074e02000380cf40630013"
    "3e0f6b9438601d094800a71e"
)
assert len(BLOCK_BYTES) == BLOCK_LEN
assert BLOCK_LEN <= HOST_LEN


def encode_j(pc: int, target: int) -> bytes:
    """NDS32 `j`: opcode 0x48 then a signed 24-bit offset in 2-byte units.

    Confirmed against the image's own jumps: 0x02E11A holds 48 00 03 38 for
    `j 0x2E78A`, and 0x02E1A2 holds 48 00 00 79 for `j 0x2E294`.
    """
    if (target - pc) % 2:
        raise ValueError("odd jump distance")
    d = (target - pc) // 2
    if not -0x800000 <= d < 0x800000:
        raise ValueError("jump out of range")
    return ((0x48 << 24) | (d & 0xFFFFFF)).to_bytes(4, "big")


def edits() -> dict:
    """Plaintext byte edits: flash address -> new bytes."""
    return {
        HOST_ADDR: BLOCK_BYTES,
        STOCK_SET_ADDR: encode_j(STOCK_SET_ADDR, GPIO_SET_ADDR),
        STOCK_CLR_ADDR: encode_j(STOCK_CLR_ADDR, GPIO_CLR_ADDR),
        QUANT_STORE_ADDR: encode_j(QUANT_STORE_ADDR, SLEW_ADDR),
    }


def expected_original() -> dict:
    """What those addresses must hold in a stock image, checked before writing.

    The host function is identified by its 4-byte prologue rather than by all 190
    bytes: the check should assert an identity, not restate the image.  The other
    three are the exact instructions being replaced.
    """
    return {
        HOST_ADDR: HOST_PROLOGUE,
        STOCK_SET_ADDR: STOCK_ENTRY_BYTES,
        STOCK_CLR_ADDR: STOCK_ENTRY_BYTES,
        QUANT_STORE_ADDR: QUANT_STORE_BYTES,
    }


#: The host function's stock prologue, `smw.adm $r6,[$sp],$r10,#0x2`.
HOST_PROLOGUE = bytes.fromhex("3a6fa8bc")


#: SHA-256 of the stock decrypted code image these patches were solved against.
STOCK_PLAINTEXT_SHA256 = (
    "319df62ca902acf2f89f3be8e98c04945959930f7d1fe943997391e8814a1a60"
)
