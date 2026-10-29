# The blip patch

The SC3 flashes its panel LEDs on for a fraction of a second at random, and at
the same moments the four fader positions momentarily read full scale. These are
two independent defects that share one trigger. This patch removes the cause of
the first and bounds the second (see [Residual risks](#residual-risks)).

**Status.** Flashed on 2026-09-26 as `SC3_V22_BLIPFIX.MVA` (container checksum
`0x0D7A`), and it is the image the device runs now. It boots and enumerates
normally. Whether the LED flash and the fader spike are gone is not confirmed
yet: both are random and infrequent, so that needs a long observation window
(see [Confirming it worked](#confirming-it-worked)).

Read [patch.md](patch.md) first. It covers the flash tool, the container format
and the recovery story that this document depends on.

## What causes it

Both halves are the same class of defect: state shared between tasks with nothing
serialising access to it. A mode change is the usual trigger, because it runs
codec teardown and rebuild while the fader scan and the display refresh are
running. Neither half needs a host, which is why it happens with the PC off.

**The LED half.** Every GPIO bit change goes through one of two shared leaf
helpers, at `0x01206C` (set) and `0x01207C` (clear), and both do an unguarded
read-modify-write on a port register. There are 367 call sites. The panel LEDs
hang off a display driver chip on a bit-banged serial link, and that link is
three bits of port 1: `0x100` data, `0x200` clock, `0x400` strobe. The codec and
converter code writes the same port 1 register, bit `0x800000`, through the same
helpers. Interrupt the codec path between its read and its write while a display
frame is being clocked out and its write restores the previous state of the clock
bit, erasing a clock edge. Every following bit then lands in the wrong register
inside the driver chip, and the frame ends with an unconditional display-on
command whether or not the data arrived, so the chip lights whatever it now
holds. The next frame rewrites it, hence a single-frame flash.

This is why the flash is not bounded by the drawing logic. All 87 writes into the
display buffer were enumerated: the four fader bar chains can drive two bytes to
`0xFF` because their blocks fall through, but every button and layout block sets
exactly one bit and then jumps out, so the drawing code can never light the
buttons together. The corruption happens on the wire, after the drawing logic has
already done the right thing.

**The fader and gain half.** The converter read at `0x0399E4` spins on a done
flag with no timeout and no lock, so when the mode-change handler disables the
converter mid-read the fader routine returns a value belonging to another job. The
quantiser then clamps any out-of-range reading to 31, which is maximum, so garbage
becomes exactly full scale every time rather than something random. That fills the
fader bar, and because the same position sets the microphone's digital gain and
two output attenuators it slams those to maximum for the duration.

## What the patch changes

| address | bytes | what |
|---|---|---|
| `0x011E66` | 140 | guard, both replacement helpers, and the slew limiter |
| `0x01206C` | 4 | stock set-bit entry becomes a jump to the replacement |
| `0x01207C` | 4 | stock clear-bit entry becomes a jump to the replacement |
| `0x026D22` | 4 | the quantiser's store becomes a jump to the slew limiter |

Plus the four-fader patch and its version byte, described in [patch.md](patch.md).

**The GPIO fix** wraps both read-modify-writes in a critical section, using the
same idiom the firmware's own operating system uses for its 48 critical sections,
and restoring the whole processor status word rather than unconditionally
re-enabling interrupts, so it stays correct when a caller already has them
masked:

```
mfsr  $r15, $psw
setgie.d
dsb
sethi $r3, #0x40010
lw    $r2, [$r3+($r0<<#0x2)]
or    $r1, $r1, $r2          ; bitc $r1,$r2,$r1 in the clear variant
sw    $r1, [$r3+($r0<<#0x2)]
mtsr  $r15, $psw
isb
ret   $lp
```

The critical section is four instructions, so the added interrupt latency is
negligible even though the display send calls these helpers a few hundred times
per frame.

**The slew limiter** sits where the quantiser accepts a new reading. A reading may
move the stored value by at most 256 counts per sample, floored at zero:

```
addi  $r15, $r8, 256      ; ceiling = previous + 256
slts  $r0, $r15, $r6      ; above it? clamp down
addi  $r15, $r8, -256     ; floor = previous - 256, never below zero
slts  $r0, $r6, $r15      ; below it? clamp up
zeh   $r6, $r6
addi.gp $r0, -37996       ; the store the original did
sh    $r6, [$r0+($r7<<#0x1)]
j     0x026D2A            ; rejoin the quantiser
```

A garbage jump to full scale therefore becomes a two-step move instead of a
hundred-percent one, and the same bound applies to the microphone and output
gains. The reading is 12-bit and the quantiser shifts right by 7, so one
displayed step is 128 counts and the limit is two steps per 40 ms sample. A
full-travel slam takes about 640 ms; normal movement is already well inside the
limit and is unaffected. The existing 101-count deadband below it is untouched.

### Two side effects of the limiter, both checked

The scan table is initialised to `-1` at `0x026CE4`, and the reading is loaded
sign-extended, so the first accepted sample after a reset is measured against
`-1`. It is therefore clamped to 255, and the faders ramp to their real positions
over about 640 ms at power-on instead of appearing instantly. Visible, harmless.

The limiter also fixes a case beyond the one it was written for. A negative
reading, which the converter can return because the result is taken as a signed
16-bit value, used to reach the quantiser and pass its range test unsigned, so it
clamped to 31 and became full scale. The limiter clamps it to a sane value first.

### Why a slew limit and not an upper deadband bound

The first design for this half was an upper bound on the accepted change, taking
a reading only when it fell in `[101, 1125)`. **It latches up.** The deadband
compares against the last *accepted* value, and a rejected sample does not update
that reference, so a fast but legitimate sweep that exceeds the window is
rejected, the next sample is further away still and is also rejected, and the
fader stays stuck until it is moved back. A slew limit has no such failure mode
because the stored reference always moves toward the target, so a fast sweep
still arrives, just over a few more samples.

The bounded converter wait that was also drafted is not included. It shortens the
stall but still returns the bad value, and its timeout constant was never
calibrated against real conversion timing, so too short a bound would break fader
reads outright.

## Where the code lives, and why there

Inside the unreferenced software-serial routine at `0x011E66`, which is 190 bytes
long and hosts all 140 bytes of this patch.

This was chosen over the zero-filled gap after the boot block, which was the
first plan, because its executability is **proven rather than inferred**: it is
real application code today. Six independent checks say it is dead. It has no
callers in the call graph, its address never appears as a word anywhere in the
image in either endianness, it is never built by a `movi` or a `sethi` immediate,
nothing branches to it, and it is preceded by a `ret` rather than falling through
from the code above, which makes it a real function start rather than the tail of
another function.

That last check is the one that matters most, and it eliminated every larger
candidate. Three functions of 140 to 146 bytes looked dead by every other measure
and all three turned out to be interior blocks of live functions, reached by
falling through from a conditional branch immediately above them. Overwriting any
of them would have broken working code.

Its entry keeps a bare `ret` as a guard. If the deadness analysis is ever wrong,
the caller gets a harmless no-op instead of running this code with the wrong
arguments, and a bare `ret` is stack safe because the original prologue never
runs.

## Building it

You supply the stock V22 `.MVA`; nothing is bundled.

```
python patch/build_blip_patch.py STOCK.MVA -o SC3_V22_BLIPFIX.MVA
```

The four-fader patch is included by default, because it is already on the device
and the host-side mixer depends on it to read all four faders. Omitting it would
produce a working image that silently removes three faders from the host. Pass
`--no-fader` only when building for a device running stock firmware.

To review the edits without a container, or without the label table:

```
python patch/build_blip_patch.py --plaintext STOCK_PLAIN.bin -o OUT.bin
```

To ask what an image already carries:

```
python patch/build_blip_patch.py --check ANY.MVA
```

The build refuses to proceed unless every target address holds the exact stock
bytes, no two edits overlap or overrun, the container checksum verifies, and the
re-encrypted result decrypts back to precisely the intended plaintext with every
untouched word left byte-identical.

## What was checked before building

- Nothing branches into the interior of either stock GPIO helper, so stranding
  their bodies is safe. All 367 references are calls to the entry points.
- The host function passes the six deadness checks above.
- The jump and conditional-branch encodings were derived from real instances in
  the image before being hand-built: two jumps and two branch-if-zero
  instructions, each confirmed to compute its own known target.
- The slew limiter's two scratch registers are both dead at the point it rejoins
  the quantiser, and its final two instructions are byte-identical to the store
  it replaces.
- Every changed instruction was disassembled in the finished container, not just
  in the intermediate file. The boot block is byte-identical to stock and the
  image size is unchanged.

## Flashing

Same tool and same two checkboxes as the four-fader patch. From
[patch.md](patch.md), repeated here because getting it wrong is expensive:

- Tool: the vendor `MV_AP82xx_BP10xx_PC_Tools`, MVA file upgrade function.
- **Both** checkboxes are required to make it write the code record: erase all
  flash, and force upgrade. Nothing else has ever produced a code write.
- The tool never announces a code write. Its log reads the same on success and on
  failure. **Judge success by reading the device, never by the tool's log.**
- Erasing all flash is survivable here for one specific reason: the code record
  spans the whole image including a complete boot block, so the erase is repaired
  by the same write. The tool itself embeds no fallback bootloader. That property
  of the file is the only thing that makes this recoverable, so do not flash a
  file that lacks it.
- After the write, enumeration can fail transiently while the device comes back.
  Re-check before concluding anything. This looked exactly like a brick once and
  was not.

## Rollback

Keep the stock `.MVA`. It is the only way back, and the builder refuses to
overwrite its own input for that reason. The stock image is identifiable by its
container checksum of `0x4531`; `--check` will also report both patches as absent
and resolve the label table exactly.

1. Flash the stock `.MVA` with the same tool and the same two checkboxes.
2. Confirm by reading the device, not by the log.
3. Note that rolling back also removes the four-fader patch, so the host-side
   mixer will see only the line-in fader until a patched image is flashed again.

## Confirming it worked

- **Enumeration**: both interfaces present, vendor `0x3142`, product `0x0C33`.
- **Faders still exported**: `A5 5A FC 00 16` must answer
  `A5 5A FC 05 FF s0 s1 s2 s3 16` with each byte in `0..31`. If this returns the
  stub constants `01 02 03 04`, the code record did not get written.
- **Faders still move**: sweep each one end to end and watch the reported bytes
  reach both `0` and `31`. This is the check that would catch a slew limiter that
  was too aggressive.
- **Audio still works**: the patched helpers are on the codec's path too, so a
  regression there would show up as no microphone or no output rather than as a
  subtle fault. Check both.
- **The symptom**: the LED flash is random and infrequent, so absence of it is
  only evidence after a long observation window. The fader spike should now be
  bounded to about two steps rather than jumping to full.

## Residual risks

1. **The host function might not be dead.** Six independent checks say it is, and
   the bare `ret` guard means a surviving caller gets a no-op rather than
   corruption, so the worst realistic outcome is that some unused feature stays
   unused. The residual case is a caller that reaches it by a means none of the
   six checks model.
2. **A system register write on every GPIO call.** Two extra system register
   accesses and two barriers per call, a few hundred times per display frame. The
   critical section is four instructions, so added interrupt latency is
   negligible, but this is a hot path and the cost is not zero.
3. **The slew limiter bounds the spike, it does not remove it.** A corrupted
   reading still moves the fader about two steps, and the microphone and output
   gains with it. Removing it entirely would need a two-sample confirm, which
   needs per-channel state this patch does not allocate.
4. **The faders ramp up over about 640 ms at power-on** rather than appearing
   immediately, for the reason described above.
5. **Very fast fader slams now take about 640 ms** to travel end to end instead
   of being immediate. Normal movement is unaffected.
