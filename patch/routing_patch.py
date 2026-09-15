"""The routing patch, as a data specification.

It stops the SC3's line input from being mixed into the microphone signal the PC
records.  It is a single byte.

WHAT THE BLEED IS
-----------------
The audio router at 0x01C0DA builds the device's output buffers once per frame.
Early in the path it sums the line-input buffer into the microphone bus:

    0x01C2A2  bnez  $r9, 0x01C2D8      ! mic bus present, go set up the loop
    0x01C2A6  mov55 $r9, $fp           ! no mic bus, the line buffer becomes it
    0x01C2A8  j8    0x01C2DE
    0x01C2AA  ...                      ! bus[i] = clips(bus[i] + line[i])
    0x01C2DC  bnezs8 0x01C2AA

$r9 is the microphone bus (context entry 1, pointer at ctx+0x28) and $fp is the
line input (context entry 7, pointer at ctx+0xD0).  Everything downstream reads
the bus: the whole effect chain, the channel-1 fader at 0x01C4EA, and finally the
stereo output mix at 0x01CD2E that writes ctx+0x160.  So line arrives in the
capture stream at full level, measured at 39 dB above the silent floor
(-61.4 dBFS silent, -22.4 dBFS with line playing).

THE FIX
-------
Retarget the branch at 0x01C2A2 from 0x01C2D8 to 0x01C2DE, so that when the
microphone bus exists the sum loop is skipped entirely.  One byte, 0x1B -> 0x1E.

The loop body is left in place.  It becomes unreachable, and leaving it makes the
diff one byte and keeps the original visible to anyone disassembling the image.

WHY NOT SOMETHING SUBTLER
-------------------------
Three alternatives were worked out and rejected:

* **Take the no-bleed path.**  The router has a second path, for modes 0x0F, 0x10
  and 0x11, that never touches the line buffer.  It is unreachable: the selector
  at 0x0144F8 returns only 1 or 6, and direct stores to the mode variable write 9.
  It also does not solve the problem, because on that path line-in is simply
  dropped rather than routed anywhere.
* **Retarget the sum into the scratch buffer at 0x2000480C**, so that line reaches
  only one output.  The copy loop at 0x01C4A0 would overwrite the result, and it is
  not a route to the headphone jack: the only code anywhere in the image that
  touches 0x2000480C is this router and the allocator at 0x01A6E4.
* **Add the line signal back after each output has read the bus.**  A real option,
  but not a one-byte change: the bus feeds three separate output builders
  (ctx+0x10C at 0x01C904, ctx+0x144 via the 0x2000480C scratch copy, and ctx+0x160
  at 0x01CD34), so line would have to be summed back into each one it is wanted in.
  That is the shape of the follow-on, not of this patch.

WHAT THIS COSTS
---------------
Three context buffers are built from the microphone bus: ctx+0x10C (stereo, built
at 0x01C8E4, fed directly at 0x01C904), ctx+0x144 (mono, 0x01CB7E, fed via the
0x2000480C scratch copy) and ctx+0x160 (stereo, 0x01CD2E, fed at 0x01CD34).
$r10 holds ctx+0x10C; it is loaded once at 0x01C174 and never redefined, which is
why it is easy to miss when reading the mixes in isolation.

So this patch removes line-in from EVERY output the router builds, not only from
the capture stream.  Expect it to be gone from the SC3's headphone jack too.

The capture endpoint was measured to be genuinely stereo (left and right
bit-identical on 0.07% of non-silent frames over 239,568 frames), so it is one of
the two stereo buffers and not the mono one.  Which of the two is circumstantial:
ctx+0x160 goes through a software ring and the sample-rate converter at 0x06C164,
which is what a USB isochronous endpoint needs, while ctx+0x10C drives an on-chip
audio DMA channel.  The flash decision does not rest on that, because all three
buffers are fed from the same bus.

If line in the headphones turns out to matter, the follow-on is a sum into
ctx+0x10C after 0x01C912, and it needs the line pointer carried past 0x01C34E
where $fp is reloaded with the frame count.  See docs/routing-patch.md.
"""

from __future__ import annotations

#: The branch that guards the line-into-microphone sum loop.
SUM_BRANCH_ADDR = 0x01C2A2

#: Where it goes in a stock image: the loop setup at 0x01C2D8.
SUM_BRANCH_STOCK_TARGET = 0x01C2D8

#: Where it goes after the patch: past the loop entirely.
SUM_BRANCH_NEW_TARGET = 0x01C2DE


def encode_bnez(pc: int, rt: int, target: int) -> bytes:
    """NDS32 `bnez $rt, target`: 0x4E, then rt, then subop 3, then imm16.

    The offset is signed and counted in 2-byte units.  Confirmed against this
    image's own branches: 0x01C2A2 holds 4E 93 00 1B for `bnez $r9, 0x01C2D8`
    (rt 9, subop 3, +0x36 bytes) and 0x01CB16 holds 4E 02 00 D8 for
    `beqz $r0, 0x01CCC6` (subop 2, +0x1B0 bytes).
    """
    if (target - pc) % 2:
        raise ValueError("odd branch distance")
    d = (target - pc) // 2
    if not -0x8000 <= d < 0x8000:
        raise ValueError("branch out of range")
    return ((0x4E << 24) | (rt << 20) | (3 << 16) | (d & 0xFFFF)).to_bytes(4, "big")


def edits() -> dict:
    """Plaintext byte edits: flash address -> new bytes."""
    return {
        SUM_BRANCH_ADDR: encode_bnez(SUM_BRANCH_ADDR, 9, SUM_BRANCH_NEW_TARGET),
    }


def expected_original() -> dict:
    """What that address must hold in a stock image, checked before writing."""
    return {
        SUM_BRANCH_ADDR: encode_bnez(SUM_BRANCH_ADDR, 9, SUM_BRANCH_STOCK_TARGET),
    }


#: SHA-256 of the stock decrypted code image this patch was solved against.
STOCK_PLAINTEXT_SHA256 = (
    "319df62ca902acf2f89f3be8e98c04945959930f7d1fe943997391e8814a1a60"
)
