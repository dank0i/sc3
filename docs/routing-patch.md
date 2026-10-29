# The routing patch

Audio fed into the SC3's line input is mixed into the microphone signal the PC
records. Anything playing into line-in is therefore also going out over USB, at a
level that is plainly audible rather than marginal.

This patch separates them: line-in stops reaching the capture stream, and stays
audible in the device's own headphone output.

It is a **separate image** from [the blip patch](blip-patch.md), and the two
cannot be combined: they share one dead host routine, so an image carries one or
the other. `--check` on either builder reports which.

**Status.** Built and checked offline on 2026-09-14. Not flashed: the device runs
the blip image, and the two cannot be combined, so none of the expected results
below have been measured on hardware yet.

## The measurement

Captured from the device's own USB capture endpoint with a WASAPI capture meter,
five seconds each, nothing else changed between the two runs:

| condition | rms |
| -- | -- |
| line input silent | -61.4 dBFS |
| line input playing | -22.4 dBFS |

So the line signal arrives in the capture stream 39 dB above the floor. That
number is the benchmark: after flashing, the playing case should drop back near
the silent figure while line-in stays audible in headphones.

## What causes it

The audio router at `0x01C0DA` sums the line input into the microphone bus, early,
before the effect chain:

```
0x01C2A2  bnez  $r9, 0x01C2D8      ! mic bus present, go set up the loop
0x01C2A6  mov55 $r9, $fp           ! no mic bus, the line buffer becomes it
0x01C2A8  j8    0x01C2DE
0x01C2AA  ...                      ! bus[i] = clips(bus[i] + line[i])
0x01C2DC  bnezs8 0x01C2AA
```

`$r9` is the microphone bus, context entry 1, pointer at `ctx+0x28`. `$fp` is the
line input, context entry 7, pointer at `ctx+0xD0`.

Everything downstream reads the bus, so once line is in it the two cannot be told
apart again: the effect chain at `0x01C424`, the channel fader at `0x01C4EA`, and
all three output buffers.

## Which buffer is which

The router writes three buffers that are fed from the bus. The firmware still
carries its vendor debug strings, and the registration sites name all three:

| buffer | built at | pointer copied from | name |
| -- | -- | -- | -- |
| `ctx+0x10C` | `0x01C8E4` | `mainAppCt+0x38`, stored at `0x01576E` | `Sink0Buf_DAC0` |
| `ctx+0x144` | `0x01CB7E` | `mainAppCt+0x3C`, stored at `0x0157B2` | `Sink2Buf_DACX` |
| `ctx+0x160` | `0x01CD2E` | `mainAppCt+0x6C`, stored at `0x019B18` | `mainAppCt.SinkBuf_UsbOut` |

So **`ctx+0x10C` drives the headphone DAC and `ctx+0x160` is the USB capture
buffer.** That is not inference: each buffer pointer is copied straight out of the
named `mainAppCt` field, and the name is bound to the field by the `free()` path
that prints it and clears it. It also agrees with the measured fact that the
capture endpoint is genuinely stereo, left and right differing on 99.93% of
non-silent frames.

Independently, `ctx+0x160` reaches USB IN endpoint `0x84` through a ring and the
sample-rate converter at `0x06C164`, and `ctx+0x10C` reaches the DAC0 hardware
FIFO through stream id `0x14`. The internal core runs at 44100, which is why only
the USB side needs rate conversion.

`$r10` holds `ctx+0x10C`. It is loaded once at `0x01C174` and never redefined
anywhere in the router, which is why it is easy to miss when reading the mixes in
isolation. An earlier draft of this patch did miss it, claimed the router had two
outputs, and would have removed line-in from the headphone jack as well.

## What the patch changes

Take line-in out of the bus, and add it back into the DAC buffer only.

| address | change |
| -- | -- |
| `0x01C2A2` | retarget one branch so the sum loop is skipped when the bus exists |
| `0x01C1D0` | jump into the space that frees up, to stash the line pointer |
| `0x01C2AA` | the stash block, 18 bytes, in the dead sum loop |
| `0x01CB08` | jump to the add-back loop and return |
| `0x011E66` | the add-back loop, 44 bytes, in an unreferenced routine |

68 bytes in total.

### Why the stash

`$fp` holds the line pointer only between `0x01C1C8` and `0x01C34E`, where it is
reloaded with the frame count. The add-back has to happen much later, after the
DAC buffer has been built. So the pointer goes into the frame's one unused word at
`sp+0x20`: the frame is 36 bytes, slots `0x00` through `0x1C` are used, and
nothing else in the function touches `0x20`.

The hook is at `0x01C1D0` rather than anywhere later because that point is reached
on both arms of the enable test above it, so `sp+0x20` is always written, with 0
standing for "no line input". Hooking inside the line-only section would have left
the slot holding stale data whenever line-in was absent.

It also stores 0 when the microphone bus is absent. In that case the router
aliases the bus to the line buffer at `0x01C2A6`, line already reaches every
output, and adding it again downstream would double it.

### Where the add-back goes

At `0x01CB08`: after the last write to the DAC buffer at `0x01CAFC`, and before
its final filter call at `0x01CB10`, so the added signal goes through the same
output stage as everything else. `$r10` and `$r6` are both live there, and the
buffer is non-null because `0x01C89E` already tested it.

### Where the code lives

The add-back loop sits in the unreferenced routine at `0x011E66`, the same host
the blip patch uses and for the same reasons: its executability is proven rather
than inferred, because it is real application code, and six independent checks say
it is dead. See [blip-patch.md](blip-patch.md#where-the-code-lives-and-why-there).

Sharing the host is deliberate. It makes an image carrying both patches impossible
to build by accident, rather than merely discouraged. Its entry keeps a bare `ret`
as a guard, and this patch enters past it with a jump rather than a call, so the
router's frame is still current when the loop reads `sp+0x20`.

## What changes audibly

Line-in no longer travels on the bus, so it no longer passes through the
microphone effect chain or the microphone channel fader. It is added to the DAC
buffer at unity gain.

Expect it to be dry, and to sit at a different level relative to the microphone
than it did before, probably higher. In stock firmware the line level in your
headphones was scaled by the **microphone** fader, which is not a sensible thing
for it to follow, but it did mean line was attenuated along with the mic.

If the level turns out to be wrong in use, the fix is to apply the line channel's
own fader to the signal before adding it. That is a call rather than a loop, so it
needs `$lp` saved and restored, which is why it is not in this version.

## What was rejected

**Take the no-bleed path.** The router has a second path, for modes `0x0F`, `0x10`
and `0x11`, that never touches the line buffer. It is unreachable: the selector at
`0x0144F8` returns only 1 or 6, and direct stores to the mode variable write 9. It
would not help anyway, because on that path line-in is dropped rather than routed.

**Remove line from the bus and stop there.** This was the first version of this
patch, and it was wrong. All three outputs are fed from the bus, so it removed
line-in from the headphone jack too, which makes the line input pointless.

**Reload the line pointer from a fixed global instead of stashing it.** The
context does appear to be the global at `gp-23576`, installed as its own callback
at `0x13682`. But the router address is also installed at `0x179CA` and `0x19F36`,
both times on a pointer loaded from a field rather than on that global, so "the
context is always that object" is not safe to assume. The stash is correct
whatever the context is.

## Reproducing it without the firmware

This repository must never carry FIFINE's firmware, and `.gitignore` enforces
that: `*.MVA`, `*.bin` and friends are excluded. So the repository ships the
recipe, not the product.

Three things make that work:

- **The patch is source.** `patch/routing_patch.py` holds every address, the bytes
  each must already contain, and the bytes to write. The two relocated blocks are
  assembled from `patch/routing_addline.s`, and their internal branches are
  resolved by the encoders in that module, since this target has no linker.
- **The label table is a derived artifact and is committed.**
  `decrypt/labels/sc3_v22.labels.gz` carries the solved per-word cipher labels,
  which is what lets the toolchain decrypt and re-encrypt an image you supply. It
  is the one binary the `.gitignore` deliberately un-ignores.
- **Identity is pinned by hash.** The builder refuses to run unless your decrypted
  image hashes to the one this patch was solved against, so it cannot silently
  apply these edits to a different firmware.

You bring your own stock `.MVA`, run the builder, and get a byte-identical result.
Confirm it with these:

| artifact | sha256 |
| -- | -- |
| stock container | `01a282431c3d82ffd64aa7095f8e151893f459094e2c5ee08010dba430cffcdd` |
| stock decrypted code | `319df62ca902acf2f89f3be8e98c04945959930f7d1fe943997391e8814a1a60` |
| patched decrypted code | `2641c0cecdd56cfddae92ade27a42a6f4b22da7406bde7541bbbd27605f388d7` |
| patched container | `ea7f03558c373d1464af53fdab265f75681099a6ed28f5588a0e7747785456b2` |

The patched container also self-identifies by its CRC16 trailer, `0xD95D`, which
`--check` prints without decrypting anything.

## Building it

```
python patch/build_routing_patch.py STOCK.MVA -o SC3_V22_ROUTING.MVA
python patch/build_routing_patch.py --check ANY.MVA
```

The four-fader patch is included by default, for the same reason as in the blip
build: it is already on the device and the host-side mixer depends on it. Use
`--no-fader` only for a device running stock firmware.

The reference build from the stock container reports:

```
PASS  re-encrypted image decrypts back to exactly the intended plaintext
PASS  0x0100bb reads back as intended
PASS  0x011e66 reads back as intended
PASS  0x01c1d0 reads back as intended
PASS  0x01c2a2 reads back as intended
PASS  0x01c2aa reads back as intended
PASS  0x01cb08 reads back as intended
PASS  0x01eca6 reads back as intended
PASS  0x01ecc6 reads back as intended
PASS  0x01ecd3 reads back as intended
PASS  34 ciphertext words changed, all inside the patched regions
      315620 of 315654 words left byte-identical
PASS  CRC16 trailer recomputed: 0xd95d (was 0x4531)
info  118 bytes differ from the input, out of 1726821
```

Of those 118 bytes, 47 are the four-fader patch and one is the version byte. The
routing fix itself is 68 bytes plus the version byte's word.

## What was checked before building

- The stock plaintext hashes to the image these patches were solved against, and
  all five stock preconditions match byte for byte.
- The `bnez` and `j` encoders reproduce real instructions from this image exactly,
  so the encodings are confirmed against live instances rather than assumed.
- Both relocated blocks were produced by the assembler, not by hand, and then
  disassembled back at their final addresses to confirm every branch target:
  the stash block's internal branch, the loop's two exits and its back edge, and
  both return jumps.
- `0x01C2DE` is a real instruction boundary, confirmed by decoding forward from
  the function prologue and by stock's own `j8 0x01C2DE` at `0x01C2A8`.
- The skipped sum loop defines only `$r0` through `$r3`, all dead at `0x01C2DE` on
  both successors. `$r0` is stale rather than uninitialised, holding the return
  value of `0x0144F8` from `0x01C22C`. Stock already reached `0x01C2DE` the same
  way, so this is not a new condition.
- The stash block fits inside the freed region with 34 bytes to spare, and the
  add-back block fits its 190-byte host with 146 to spare. Both bounds are
  asserted at import time, so a future edit that outgrew them would fail loudly
  rather than silently overwrite live code.
- Changed bytes land only in the five patch sites, the four-fader sites, and the
  version byte.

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

Flash this **or** the blip image. They share a host routine, so there is no
combined build.

## Rollback

Keep the stock `.MVA`. It is the only way back, and the builder refuses to
overwrite its own input for that reason. The stock image has container checksum
`0x4531`; this image has `0xD95D`; the blip image has `0x0D7A`.

Rolling back to stock also removes the four-fader patch, so the host-side mixer
will see only the line-in fader until a patched image is flashed again.

## Confirming it worked

- **Enumeration**: both interfaces present, vendor `0x3142`, product `0x0C33`.
- **Faders still exported**: `A5 5A FC 00 16` must answer
  `A5 5A FC 05 FF s0 s1 s2 s3 16` with each byte in `0..31`. The stub constants
  `01 02 03 04` mean the code record did not get written.
- **The microphone still works.** This patch is on the microphone bus, so a
  mistake shows up as a dead or wrong-sounding microphone rather than as something
  subtle. Check this before anything else.
- **Capture is clean**: play into line-in and measure the capture stream. Silent
  and playing should now read within a few dB of each other, against the 39 dB gap
  measured before. Use the same meter and the same source for both.
- **Headphones still have line-in**: with headphones in the SC3, playing into
  line-in should still be audible. This is the half the first version of this
  patch got wrong, so check it explicitly rather than assuming.
- **Level sanity**: line-in is now added at unity and no longer follows the
  microphone fader. Check it is not unpleasantly loud relative to the microphone.
