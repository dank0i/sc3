# The routing patch

Audio fed into the SC3's line input is mixed into the microphone signal the PC
records. Anything playing into line-in is therefore also going out over USB, at a
level that is plainly audible rather than marginal.

This patch stops that. It is one byte.

It is a **separate image** from [the blip patch](blip-patch.md). The two fix
unrelated defects, and each one is kept flashable and rollable back on its own.
`--check` on either builder reports which of the two an image carries.

## The measurement

Captured from the device's own USB capture endpoint with a WASAPI capture meter,
five seconds each, nothing else changed between the two runs:

| condition | rms |
| -- | -- |
| line input silent | -61.4 dBFS |
| line input playing | -22.4 dBFS |

So the line signal arrives in the capture stream 39 dB above the floor. That
number is the benchmark for this patch: after flashing, the playing case should
drop back to near the silent figure.

## What causes it

The audio router at `0x01C0DA` builds the device's output buffers once per frame.
Early in the path it sums the line input into the microphone bus:

```
0x01C2A2  bnez  $r9, 0x01C2D8      ! mic bus present, go set up the loop
0x01C2A6  mov55 $r9, $fp           ! no mic bus, the line buffer becomes it
0x01C2A8  j8    0x01C2DE
0x01C2AA  ...                      ! bus[i] = clips(bus[i] + line[i])
0x01C2DC  bnezs8 0x01C2AA
```

`$r9` is the microphone bus, context entry 1, pointer at `ctx+0x28`. `$fp` is the
line input, context entry 7, pointer at `ctx+0xD0`. The context is an array of
`0x1C`-byte source descriptors with an enable byte at `+0x02` and a buffer pointer
at `+0x0C`.

Everything downstream reads the bus, so once line is in it there is no later point
at which the two can be told apart:

- the effect chain at `0x01C424` through `0x01C498`
- the channel fader at `0x01C4EA`
- the stereo output mix at `0x01CD2E`, which writes `ctx+0x160`

`0x01C4EA` is worth a note because its name is misleading in a disassembly. It
calls `0x028B76`, which looks like a mixer submit and is not: it reads a per-channel
struct at `gp-23576`, stride `0x1C`, and applies that channel's volume **to the
caller's buffer in place**, ramping if the target and current gains differ. It
routes nothing. So there is no "submit to the headphone mixer" step to hook.

## What the patch changes

One byte, at `0x01C2A5`, `0x1B` to `0x1E`. It retargets the branch:

```
0x01C2A2  bnez  $r9, 0x01C2DE      ! was 0x01C2D8
```

When the microphone bus exists, the sum loop is now skipped entirely and the bus
stays microphone-only all the way to the capture mix.

The loop body is left in the image. It becomes unreachable, and leaving it keeps
the diff to a single byte and keeps the original visible to anyone disassembling.

The `$r9 == 0` case is untouched: with no microphone bus the line buffer still
becomes the bus, exactly as in stock. So is the line gain call at `0x01C2E2`
through `0x01C310`, so anything downstream of `ctx+0xD0` is unaffected.

## What was rejected

**Take the no-bleed path.** The router has a second path, for modes `0x0F`, `0x10`
and `0x11`, that never touches the line buffer. It is unreachable: the selector at
`0x0144F8` returns only 1 or 6, and direct stores to the mode variable write 9. It
would not help anyway, because on that path line-in is dropped rather than routed
anywhere, so it is the same outcome as this patch with more moving parts.

**Retarget the sum into the scratch buffer at `0x2000480C`,** so line reaches only
one output. The copy loop at `0x01C4A0` overwrites that buffer after the sum would
have run, and it is not a route to anything external: the only code in the whole
image that touches `0x2000480C` is this router and the allocator at `0x01A6E4`.
(The other copy loop, at `0x01C274`, is on the unreachable mode path above and is
not a reason for anything.)

**Add the line signal back after each output has read the bus.** This is a real
option, not a dead end, but it is not a one-byte change: the bus feeds three
separate output builders spread across the function, so line would have to be
summed back into each one you want it in. It is the right shape for the follow-on
described below, and it was not needed for the goal here.

## What this also removes

An earlier draft of this document said the router writes two output buffers and
that the only stereo destination is `ctx+0x160`. Both were wrong, and an
independent review caught it. The correction matters, because it changes what you
should expect after flashing.

Three context buffers are built from the microphone bus:

| buffer | built at | shape | how the bus reaches it |
| -- | -- | -- | -- |
| `ctx+0x10C` | `0x01C8E4` | stereo | directly, `lhs $r4,[$r9+...]` at `0x01C904` |
| `ctx+0x144` | `0x01CB7E` | mono | via the scratch copy at `0x2000480C` |
| `ctx+0x160` | `0x01CD2E` | stereo | directly, at `0x01CD34` |

`$r10` holds `ctx+0x10C`. It is loaded once at `0x01C174` and never redefined
anywhere in the function, which is why it is easy to miss when reading the mixes
in isolation.

So the honest statement of this patch is not "line-in stops reaching the capture
stream". It is **line-in stops reaching every output the router builds**. Its only
remaining fate is the in-place filter call at `0x01C310`, into a buffer nothing
reads afterwards.

**Expect line-in to be gone from the SC3's headphone jack too.** The only way it
survives would be an analog bypass the firmware never sees, which cannot be ruled
out from the image. This does not change whether the patch is safe, and it is one
flash to roll back, but it is the cost and it should not be discovered by surprise.

### Which stereo buffer is the capture endpoint

Strongly indicated, not proven. Each descriptor carries its own callback pair:

| buffer | callbacks | what they drive |
| -- | -- | -- |
| `ctx+0x10C` | `0x02F8E4` | `0x03C808` stream `0x14`, then MMIO `0x4000D000 + (chan<<5)`, an on-chip audio DMA channel |
| `ctx+0x144` | `0x02F908` / `0x02F8C6` | `0x03C808` stream `0x15`, the same hardware path, mono |
| `ctx+0x160` | `0x0195F0` / `0x019554` | a software ring at `gp-31140`, through the sample-rate converter at `0x06C164` |

A ring plus asynchronous rate conversion is what a USB isochronous endpoint needs
and what a hardware DAC channel does not, which agrees with the measurement that
the capture endpoint is stereo. Treat it as circumstantial. The flash decision
does not rest on it, because all three buffers are fed from the same bus.

### The follow-on, if line in the cans turns out to matter

Sum the line buffer into `ctx+0x10C` after `0x01C912`, not into the mono buffer as
an earlier draft suggested. That needs the line pointer carried past `0x01C34E`,
where `$fp` is reloaded with the frame count. Two routes: stash it in the frame's
one unused word at `sp+0x20`, or keep `$fp` and retarget its later uses, which are
all frame-count uses that `$r6` already holds.

## Reproducing it without the firmware

This repository must never carry FIFINE's firmware, and `.gitignore` enforces
that: `*.MVA`, `*.bin` and friends are excluded. So the repository ships the
recipe, not the product.

Three things make that work:

- **The patch is source.** `patch/routing_patch.py` holds the whole thing: one
  address, the bytes it must already hold, and the bytes to write. There is no
  binary to distribute, because a one-byte edit expressed as an address and a
  value is complete.
- **The label table is a derived artifact and is committed.**
  `decrypt/labels/sc3_v22.labels.gz` carries the solved per-word cipher labels,
  which is what lets the toolchain decrypt and re-encrypt an image you supply.
  It is the one binary the `.gitignore` deliberately un-ignores.
- **Identity is pinned by hash, not by shipping bytes.** The builder refuses to
  run unless your decrypted image hashes to the one this patch was solved
  against, so it cannot silently apply an edit to a different firmware.

You bring your own stock `.MVA`, run the builder, and get a byte-identical
result. Confirm it with these:

| artifact | sha256 |
| -- | -- |
| stock container | `01a282431c3d82ffd64aa7095f8e151893f459094e2c5ee08010dba430cffcdd` |
| stock decrypted code | `319df62ca902acf2f89f3be8e98c04945959930f7d1fe943997391e8814a1a60` |
| patched decrypted code | `34aee20184c2f245695f7548589b5355eda2c3dc37a4083c32481235f52741e8` |
| patched container | `c3c7e8acc4dc170066488d44dab5d024b19a6d7b816b5162a54a8f78ecfe4637` |

The patched container also self-identifies by its CRC16 trailer, `0x79F5`, which
`--check` prints without decrypting anything.

## What was checked before building

- The stock plaintext hashes to the image these patches were solved against.
- `0x01C2A2` holds `4E 93 00 1B` in the stock image, and the encoder reproduces
  exactly those bytes from `bnez $r9, 0x01C2D8`, so the encoding is confirmed
  against a real instance rather than assumed.
- Disassembling the patched plaintext shows `bnez $r9, 0x01C2DE`, and the fall
  through at `0x01C2DE` reaches `beqz $fp, 0x01C314` as before.
- The skipped block defines exactly `$r0`, `$r1`, `$r2` and `$r3`, and stores only
  into the bus. All four are dead at `0x01C2DE` on both successors: the
  fall-through redefines them across `0x01C2E2` to `0x01C30A` before the call at
  `0x01C310`, and the branch target redefines them across `0x01C314` to `0x01C348`
  before the call at `0x01C34A`. `$r0` is stale rather than uninitialised, holding
  the return value of `0x0144F8` from `0x01C22C`. Stock already reached `0x01C2DE`
  the same way via the `j8` at `0x01C2A8`, so none of this is a new condition.
- Exactly one byte differs inside the router function, `0x01C0DA` to `0x01CE62`.
- Rebuilding the blip image after the shared `--check` fix gives a byte-identical
  file, so that fix changed reporting only.

## Flashing

Identical to the blip patch: same tool, same two checkboxes, same warnings. See
[blip-patch.md](blip-patch.md#flashing) and [patch.md](patch.md). The short
version, because getting it wrong is expensive:

- Vendor `MV_AP82xx_BP10xx_PC_Tools`, MVA file upgrade.
- **Both** erase-all-flash and force-upgrade, or no code record is written.
- The tool's log reads the same on success and on failure. Judge by reading the
  device.
- Enumeration can fail transiently while the device comes back. Re-check before
  concluding anything.

Flash this **or** the blip image, not both. They are separate images, and the
device holds one.

## Rollback

Keep the stock `.MVA`. It is the only way back, and the builder refuses to
overwrite its own input for that reason. The stock image has container checksum
`0x4531`; this image has `0x79F5`; the blip image has `0x0D7A`.

Rolling back to stock also removes the four-fader patch, so the host-side mixer
will see only the line-in fader until a patched image is flashed again.

## Confirming it worked

- **Enumeration**: both interfaces present, vendor `0x3142`, product `0x0C33`.
- **Faders still exported**: `A5 5A FC 00 16` must answer
  `A5 5A FC 05 FF s0 s1 s2 s3 16` with each byte in `0..31`. The stub constants
  `01 02 03 04` mean the code record did not get written.
- **The microphone still works.** This patch is on the microphone bus, so a
  mistake here shows up as a dead or wrong-sounding microphone, not as something
  subtle. Check before anything else.
- **The fix itself**: play into line-in and measure the capture stream. Silent and
  playing should now read within a few dB of each other, against the 39 dB gap
  measured before. Use the same meter and the same source for both, since the
  comparison is what matters and not the absolute number.
- **The known cost**: headphones into the SC3, something playing into line-in.
  Expect it to be gone, for the reason in "What this also removes". If it is still
  audible, that is an analog bypass, not the firmware.
