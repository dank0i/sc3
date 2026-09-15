"""The routing patch, as a data specification.

It separates the SC3's line input from the microphone signal the PC records,
while keeping line-in audible in the device's own headphone output.

THE BLEED
---------
The audio router at 0x01C0DA sums the line-input buffer into the microphone bus
at 0x01C2AA, before the effect chain.  Everything downstream reads that bus,
including the mix at 0x01CD2E that builds the USB capture buffer.  So line-in
arrives in the capture stream at full level: measured at 39 dB above the silent
floor (-61.4 dBFS silent, -22.4 dBFS with line playing).

WHICH BUFFER IS WHICH, AND HOW THAT WAS SETTLED
-----------------------------------------------
The router writes three buffers that are fed from the bus.  The firmware still
carries its vendor debug strings, and the registration sites name all three:

  ctx+0x10C  <- mainAppCt+0x38, stored at 0x01576E   "Sink0Buf_DAC0"
  ctx+0x144  <- mainAppCt+0x3C, stored at 0x0157B2   "Sink2Buf_DACX"
  ctx+0x160  <- mainAppCt+0x6C, stored at 0x019B18   "mainAppCt.SinkBuf_UsbOut"

So ctx+0x10C is the DAC that drives the headphone jack and ctx+0x160 is the USB
capture buffer.  This is not inference: each buffer pointer is copied straight
out of the named mainAppCt field, and the name is bound to the field by the
free() path that prints it and clears it.  It agrees with the measurement that
the capture endpoint is genuinely stereo.

WHAT THE PATCH DOES
-------------------
Take line-in out of the bus, and add it back into the DAC buffer only.

  1. 0x01C2A2  retarget one branch so the sum loop is skipped when the bus
               exists.  The bus then stays microphone-only all the way to the
               capture mix, and the loop body at 0x01C2AA becomes dead.
  2. 0x01C1D0  jump into that dead space, stash the line pointer, come back.
  3. 0x01C2AA  the stash block, in the space step 1 freed.
  4. 0x01CB08  jump to the add-back loop and return.
  5. 0x011E66  the add-back loop, in an unreferenced routine.

WHY THE STASH
-------------
$fp holds the line pointer only between 0x01C1C8 and 0x01C34E, where it is
reloaded with the frame count.  The add-back has to happen much later, after the
DAC buffer has been built.  So the pointer goes into the frame's one unused word
at sp+0x20: the frame is 36 bytes and slots 0x00 through 0x1C are used, so 0x20
is free and nothing else in the function touches it.

The stash is hooked at 0x01C1D0 rather than anywhere later because that point is
reached on both arms of the enable test above it, so sp+0x20 is always written,
with 0 standing for "no line input".

It also stores 0 when the microphone bus is absent.  In that case the router
aliases the bus to the line buffer at 0x01C2A6, line already reaches every
output, and adding it again downstream would double it.

WHERE THE ADD-BACK GOES
-----------------------
At 0x01CB08, after the last write to the DAC buffer (0x01CAFC) and before its
final filter call at 0x01CB10, so the added signal goes through the same output
stage as everything else.  $r10 holds that buffer and is loaded once at 0x01C174
and never redefined; $r6 holds the frame count and is loaded once at 0x01C0E2.
Both are live.  The buffer is non-null because 0x01C89E already tested it.

WHERE THE CODE LIVES
--------------------
The add-back loop sits in the unreferenced routine at 0x011E66, the same host the
blip patch uses, and for the same reasons: its executability is proven rather
than inferred because it is real application code, and six independent checks say
it is dead.  See docs/blip-patch.md.

Sharing the host means an image can carry the routing patch or the blip patch,
never both.  That is deliberate.  The two fix unrelated defects and are meant to
be flashed and measured one at a time, and sharing the host makes a combined
image impossible to build by accident rather than merely discouraged.

Its entry keeps a bare ret as a guard, so a caller that should not exist gets a
harmless no-op.  That is stack safe because the original prologue never runs, and
this patch enters past it by a jump, not a call, so the router's frame and $sp
are still current when the loop reads sp+0x20.

WHAT CHANGES AUDIBLY
--------------------
Line-in no longer passes through the microphone effect chain or the microphone
channel fader, because it no longer travels on the bus.  It is added to the DAC
buffer at unity gain.  Expect it to sit at a different, probably higher level
than before relative to the microphone, and to be dry.  If that turns out to be
wrong for real use, the fix is to apply the line channel's own fader to it, which
means a call rather than a loop and so needs $lp saved.
"""

from __future__ import annotations

# ---------------------------------------------------------------- addresses

#: The branch guarding the line-into-bus sum loop, and its two targets.
SUM_BRANCH_ADDR = 0x01C2A2
SUM_BRANCH_STOCK_TARGET = 0x01C2D8
SUM_BRANCH_NEW_TARGET = 0x01C2DE

#: Hooked to stash the line pointer. Reached on both arms of the enable test at
#: 0x01C1C0, so sp+0x20 is always written.
STASH_HOOK_ADDR = 0x01C1D0
STASH_HOOK_RETURN = 0x01C1D4

#: The stash block, in the space the retargeted branch frees.
STASH_ADDR = 0x01C2AA
#: The dead region runs to here. The block must fit inside it.
STASH_REGION_END = 0x01C2DE

#: Hooked to add line-in back into the DAC buffer.
ADDLINE_HOOK_ADDR = 0x01CB08
ADDLINE_HOOK_RETURN = 0x01CB0C

#: The host routine, and the entry point past its guard ret.
HOST_ADDR = 0x011E66
HOST_LEN = 190
ADDLINE_ADDR = HOST_ADDR + 2

#: The frame slot the line pointer is stashed in.
STASH_SLOT = 0x20

# ---------------------------------------------------------------- code

#: The stash block. Assembled from patch/routing_addline.s, with the internal
#: branch and the return jump resolved for STASH_ADDR.
#:
#:   mov55    $r0,$fp
#:   bnez     $r9,+6            ! bus present, keep the pointer
#:   movi55   $r0,#0            ! bus absent, the router aliases it to line
#:   swi37.sp $r0,[+#0x20]
#:   lbi.gp   $r0,[+#-38943]    ! the displaced instruction
#:   j        0x01C1D4
STASH_BYTES = bytes.fromhex(
    "801c4e9300038400f0882e0767e148ff"
    "ff8e"
)

#: The add-back loop, resolved for HOST_ADDR.
#:
#:   ret5     $lp               ! guard; the entry point is the next instruction
#:   lwi37.sp $r4,[+#0x20]      ! the stashed line pointer
#:   beqz38   $r4,done          ! no line input, or aliased to the bus
#:   movi55   $r0,#0
#:   slli333  $r1,$r6,#1        ! halfword count = frames * 2
#:   beqz38   $r1,done          ! empty frame
#:   loop:
#:   lhs      $r2,[$r10+($r0<<#1)]
#:   lhs      $r3,[$r4+($r0<<#1)]
#:   add45    $r2,$r3
#:   clips    $r2,$r2,#0xf
#:   sh       $r2,[$r10+($r0<<#1)]
#:   addi45   $r0,#1
#:   slts45   $r0,$r1
#:   bnezs8   loop
#:   done:
#:   addi.gp  $r0,#-27100       ! the displaced instruction
#:   j        0x01CB0C
ADDLINE_BYTES = bytes.fromhex(
    "dd9ef408c41084009471c10d38250111"
    "38320111884342213c04382501098c01"
    "e001e9f53e0f96244800563f"
)

assert len(STASH_BYTES) <= STASH_REGION_END - STASH_ADDR
assert len(ADDLINE_BYTES) <= HOST_LEN

# ---------------------------------------------------------------- encoders

def encode_j(pc: int, target: int) -> bytes:
    """NDS32 `j`: opcode 0x48 then a signed 24-bit offset in 2-byte units.

    Confirmed against this image's own jumps: 0x01C29E holds 48 00 01 44 for
    `j 0x01C526`, and 0x01C526 - 0x01C29E is 0x288, half of which is 0x144.
    """
    if (target - pc) % 2:
        raise ValueError("odd jump distance")
    d = (target - pc) // 2
    if not -0x800000 <= d < 0x800000:
        raise ValueError("jump out of range")
    return ((0x48 << 24) | (d & 0xFFFFFF)).to_bytes(4, "big")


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
        STASH_HOOK_ADDR: encode_j(STASH_HOOK_ADDR, STASH_ADDR),
        STASH_ADDR: STASH_BYTES,
        ADDLINE_HOOK_ADDR: encode_j(ADDLINE_HOOK_ADDR, ADDLINE_ADDR),
        HOST_ADDR: ADDLINE_BYTES,
    }


def expected_original() -> dict:
    """What those addresses must hold in a stock image, checked before writing.

    The host is identified by its 4-byte prologue rather than by all 190 bytes:
    the check should assert an identity, not restate the image.  The others are
    the exact instructions being replaced.
    """
    return {
        SUM_BRANCH_ADDR: encode_bnez(SUM_BRANCH_ADDR, 9, SUM_BRANCH_STOCK_TARGET),
        STASH_HOOK_ADDR: STASH_HOOK_BYTES,
        STASH_ADDR: SUM_LOOP_HEAD,
        ADDLINE_HOOK_ADDR: ADDLINE_HOOK_BYTES,
        HOST_ADDR: HOST_PROLOGUE,
    }


#: `lbi.gp $r0,[+#-38943]`, the instruction displaced by the stash hook.
STASH_HOOK_BYTES = bytes.fromhex("2e0767e1")

#: `addi.gp $r0,#-27100`, the instruction displaced by the add-back hook.
ADDLINE_HOOK_BYTES = bytes.fromhex("3e0f9624")

#: The first four bytes of the sum loop the stash block overwrites,
#: `slli333 $r1,$r0,#0x2` then the start of `lhs $r3,[$fp+($r0<<#0x2)]`.
SUM_LOOP_HEAD = bytes.fromhex("9442383e")

#: The host routine's stock prologue, `smw.adm $r6,[$sp],$r10,#0x2`.
HOST_PROLOGUE = bytes.fromhex("3a6fa8bc")


#: SHA-256 of the stock decrypted code image this patch was solved against.
STOCK_PLAINTEXT_SHA256 = (
    "319df62ca902acf2f89f3be8e98c04945959930f7d1fe943997391e8814a1a60"
)
