#!/usr/bin/env python3
"""Build the routing-fix firmware patch from a stock SC3 V22 .MVA.

    python patch/build_routing_patch.py STOCK.MVA -o SC3_V22_ROUTING.MVA
    python patch/build_routing_patch.py --check ANY.MVA
    python patch/build_routing_patch.py --plaintext STOCK_PLAIN.bin -o OUT.bin

You supply the stock firmware; nothing is bundled here.  The build is
deterministic: given the same input it produces a byte-identical output.

WHAT GOES IN
------------
Two patch sets are applied together:

  * the routing fix (patch/routing_patch.py), which is the point of this build.
    It stops line-in from being summed into the microphone bus, so it no longer
    appears in the capture stream the PC records.
  * the four-fader patch (patch/fader_patch.py), which is already installed on
    the device and which the host-side mixer depends on to read all four faders.
    Leaving it out would produce a working image that silently removes three
    faders from the host, so it is included by default.

Use --no-fader only when building for a device that is running stock firmware.

THIS IS NOT THE BLIP IMAGE
--------------------------
The blip fix (atomic GPIO plus the fader slew limiter) is deliberately NOT in
this build.  The two are separate images so that each can be flashed, measured
and rolled back on its own.  Flash one or the other, not a mental merge of both.
--check reports whether an image carries the blip patch, so you can see which of
the two you are looking at.

READ docs/routing-patch.md BEFORE FLASHING ANYTHING.  Flashing requires erasing
all flash, which is only survivable because of a specific property of this file.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from decrypt import container, image, labels  # noqa: E402
import routing_patch as routing  # noqa: E402
import fader_patch as fader  # noqa: E402


def die(msg):
    sys.exit(f"error: {msg}")


def collect(with_fader: bool, with_version_bump: bool):
    """The full edit set, and what each address must hold beforehand."""
    todo = dict(routing.edits())
    want = dict(routing.expected_original())
    if with_fader:
        overlap = set(todo) & set(fader.PATCH_EDITS)
        if overlap:
            die(f"the two patch sets overlap at {sorted(hex(a) for a in overlap)}")
        todo.update(fader.PATCH_EDITS)
        want.update(fader.EXPECTED_ORIGINAL)
    if with_version_bump:
        todo[fader.VERSION_BYTE_ADDR] = bytes([fader.VERSION_BYTE_PATCHED])
    # No edit may run into the next one.
    bounds = sorted((a, a + len(v)) for a, v in todo.items())
    for (a0, e0), (a1, _) in zip(bounds, bounds[1:]):
        if e0 > a1:
            die(f"edit at {a0:#08x} overruns the edit at {a1:#08x}")
    return todo, want


def check_preconditions(plain, want, todo, with_fader):
    for addr, expect in sorted(want.items()):
        have = plain[addr : addr + len(expect)]
        if have == todo[addr]:
            die(f"{addr:#08x} already holds the patch; this image is already patched")
        if have != expect:
            die(f"{addr:#08x} does not hold the expected stock bytes\n"
                f"  expected {expect.hex(' ')[:96]}\n"
                f"  found    {have.hex(' ')[:96]}\n"
                "  refusing to patch an image this script does not recognise")
    if with_fader and plain[fader.VERSION_BYTE_ADDR] != fader.VERSION_BYTE_ORIGINAL:
        die(f"version byte at {fader.VERSION_BYTE_ADDR:#08x} is "
            f"{plain[fader.VERSION_BYTE_ADDR]:#04x}, expected "
            f"{fader.VERSION_BYTE_ORIGINAL:#04x}")


def apply_edits(plain, todo):
    out = bytearray(plain)
    for addr, data in sorted(todo.items()):
        out[addr : addr + len(data)] = data
        print(f"  patch {addr:#08x}  {len(data):>3} bytes  {data.hex(' ')[:60]}"
              f"{' ...' if len(data) > 20 else ''}")
    return bytes(out)


def refuse_if_same_file(out, src):
    out_p, src_p = Path(out), Path(src)
    try:
        same = out_p.exists() and out_p.samefile(src_p)
    except OSError:
        same = False
    if same or out_p.resolve() == src_p.resolve():
        die("--output is the input image. That is your only rollback if a "
            "flash goes wrong; refusing to overwrite it.")


# --------------------------------------------------------------------------
# plaintext mode: exercises the edit logic with no container and no label table
# --------------------------------------------------------------------------

def cmd_plaintext(args):
    refuse_if_same_file(args.output or "SC3_V22_ROUTING.bin", args.image)
    try:
        plain = open(args.image, "rb").read()
    except OSError as exc:
        die(f"cannot read {args.image}: {exc}")
    got = hashlib.sha256(plain).hexdigest()
    print(f"input : {args.image}  {len(plain)} bytes")
    print(f"  sha256 {got}")
    if got != routing.STOCK_PLAINTEXT_SHA256:
        if args.force:
            print("  WARNING: not the reference stock plaintext; --force given")
        else:
            die("this is not the stock decrypted image these patches were solved "
                f"against\n  expected sha256 {routing.STOCK_PLAINTEXT_SHA256}\n"
                "  pass --force only if you know why it differs")

    todo, want = collect(not args.no_fader, not args.no_version_bump)
    check_preconditions(plain, want, todo, not args.no_fader)
    print(f"\napplying {len(todo)} edits")
    patched = apply_edits(plain, todo)

    print("\nverification")
    ok = True
    same_len = len(patched) == len(plain)
    print(f"  {'PASS' if same_len else 'FAIL'}  size unchanged ({len(patched)} bytes)")
    ok &= same_len
    for addr, data in sorted(todo.items()):
        good = patched[addr : addr + len(data)] == data
        print(f"  {'PASS' if good else 'FAIL'}  {addr:#08x} reads back as intended")
        ok &= good
    diff = [i for i in range(len(plain)) if plain[i] != patched[i]]
    touched = set()
    for addr, data in todo.items():
        touched.update(range(addr, addr + len(data)))
    inside = all(i in touched for i in diff)
    print(f"  {'PASS' if inside else 'FAIL'}  {len(diff)} bytes differ, all inside "
          "the patched regions")
    ok &= inside
    if args.no_fader and not args.no_version_bump:
        pass
    elif not args.no_fader:
        pass
    if not ok:
        die("verification failed; nothing was written")

    if args.dry_run:
        print("\ndry run: no file written")
        return
    out = args.output or "SC3_V22_ROUTING.bin"
    with open(out, "wb") as fh:
        fh.write(patched)
    print(f"\nwrote {len(patched)} bytes to {out}")
    print(f"  sha256 {hashlib.sha256(patched).hexdigest()}")
    print("\nThis is a PLAINTEXT image. It is for disassembly and review only;")
    print("it is not flashable. Build from the stock .MVA to get a flashable file.")


# --------------------------------------------------------------------------
# container mode
# --------------------------------------------------------------------------

def load_mva(path):
    try:
        return container.load(path)
    except FileNotFoundError:
        die(f"no such file: {path}")
    except OSError as exc:
        die(f"cannot read {path}: {exc}")
    except container.MvaError as exc:
        die(f"{path} is not a usable MVA container: {exc}")


def decrypt(mva, force=False):
    try:
        table, exact = image.resolve_table(mva, force=force)
        code = mva.record(container.TYPE_CODE)
        plain, stats = image.decrypt_code(code.payload, table)
    except (image.DecryptError, container.MvaError, labels.LabelError) as exc:
        die(str(exc))
    return code, table, plain, stats, exact


def cmd_check(path):
    mva = load_mva(path)
    print(f"{path}")
    print(f"  chip {mva.chip:#04x} gen {mva.generation:#04x}, "
          f"CRC {mva.stored_crc:#06x} {'OK' if mva.crc_ok else 'MISMATCH'}")
    code, table, plain, _, exact = decrypt(mva, force=True)
    print(f"  label table: {table.name}"
          f"{'' if exact else '   (assumed - not the image it was solved for)'}")
    specs = [
        ("routing", routing.edits(), routing.expected_original()),
        ("four-fader", fader.PATCH_EDITS, fader.EXPECTED_ORIGINAL),
    ]
    # Reported, never applied: this build does not carry the blip fix, but it is
    # useful to be told which of the two images you are holding.
    try:
        import blip_patch as blip  # noqa: PLC0415
        specs.append(("blip (not ours)", blip.edits(), blip.expected_original()))
    except ImportError:
        pass
    # The routing and blip patches share one dead host routine, so at most one
    # of them can be installed. Whichever block is sitting there is positive
    # evidence that the other is absent, not an unrecognised image.
    shared_host = getattr(routing, "HOST_ADDR", None)
    host_blocks = []
    if shared_host is not None:
        for _, spec_edits, _ in specs:
            block = spec_edits.get(shared_host)
            if block is not None:
                host_blocks.append(block)
    for name, spec_edits, spec_orig in specs:
        patched = clean = other = 0
        for addr, wanted in spec_edits.items():
            # The two comparisons use different lengths on purpose. An edit is
            # the full block that gets written, but the stock side is an
            # identity check (a function prologue, say) that is deliberately
            # shorter. Comparing stock over the edit's length reports a clean
            # image as unrecognised.
            orig = spec_orig[addr]
            if plain[addr : addr + len(wanted)] == wanted:
                patched += 1
            elif plain[addr : addr + len(orig)] == orig:
                clean += 1
            elif addr == shared_host and any(
                plain[addr : addr + len(other_block)] == other_block
                for other_block in host_blocks
                if other_block != wanted
            ):
                clean += 1
            else:
                other += 1
        if other:
            verdict = "UNRECOGNISED - do not flash"
        elif patched == len(spec_edits):
            verdict = "present"
        elif clean == len(spec_edits):
            verdict = "not present (stock)"
        else:
            verdict = "PARTIAL - do not flash"
        print(f"  {name:<15}: {verdict}")
    return 0


def cmd_build(args):
    out_name = args.output or "SC3_V22_ROUTING.MVA"
    refuse_if_same_file(out_name, args.image)
    mva = load_mva(args.image)
    if not mva.crc_ok:
        die(f"input CRC16 is {mva.stored_crc:#06x} but the file computes "
            f"{mva.computed_crc:#06x}; this file is damaged")
    code, table, plain, stats, exact = decrypt(mva, force=True)
    if not exact:
        die("no label table matches this image's code record.\n"
            "  e(a) and s(a) have no closed form; a new image needs its own\n"
            "  label solve and its own R table. See docs/cipher.md.")
    print(f"input : {args.image}")
    print(f"  label table {table.name}")
    print(f"  {stats['solved']} words decrypted, {stats['passthrough']} stored-plaintext, "
          f"{stats['unsolved']} unsolved")

    todo, want = collect(not args.no_fader, not args.no_version_bump)
    check_preconditions(plain, want, todo, not args.no_fader)
    print(f"\napplying {len(todo)} edits")
    patched_plain = apply_edits(plain, todo)

    new_payload = image.encrypt_code(patched_plain, code.payload, table)
    out_raw = container.rebuild(mva, {container.TYPE_CODE: new_payload})

    if not verify(mva, code, table, out_raw, patched_plain, todo):
        die("verification failed; nothing was written")

    if args.dry_run:
        print("\ndry run: no file written")
        return
    try:
        with open(out_name, "wb") as fh:
            fh.write(out_raw)
    except OSError as exc:
        die(f"cannot write {out_name}: {exc}")
    print(f"\nwrote {len(out_raw)} bytes to {out_name}")
    print("READ docs/routing-patch.md BEFORE FLASHING.")


def verify(mva, code, table, out_raw, want_plain, todo):
    print("\nverification")
    ok = True
    new = container.parse(out_raw)
    new_code = new.record(container.TYPE_CODE)

    back, _ = image.decrypt_code(new_code.payload, table)
    same_plain = back == want_plain
    print(f"  {'PASS' if same_plain else 'FAIL'}  re-encrypted image decrypts back "
          "to exactly the intended plaintext")
    ok &= same_plain

    for addr, data in sorted(todo.items()):
        good = back[addr : addr + len(data)] == data
        print(f"  {'PASS' if good else 'FAIL'}  {addr:#08x} reads back as intended")
        ok &= good

    old_ct, n = image.code_words(code.payload)
    new_ct, _ = image.code_words(new_code.payload)
    changed = [i for i in range(n) if old_ct[i] != new_ct[i]]
    touched = set()
    for addr, data in todo.items():
        for off in range(len(data)):
            touched.add((addr + off) // 4)
    inside = all(i in touched for i in changed)
    print(f"  {'PASS' if inside else 'FAIL'}  {len(changed)} ciphertext words changed, "
          f"all inside the patched regions")
    print(f"        {n - len(changed)} of {n} words left byte-identical")
    ok &= inside

    crc_ok = new.crc_ok
    print(f"  {'PASS' if crc_ok else 'FAIL'}  CRC16 trailer recomputed: "
          f"{new.stored_crc:#06x} (was {mva.stored_crc:#06x})")
    ok &= crc_ok

    diff = sum(1 for a, b in zip(mva.raw, out_raw) if a != b)
    print(f"  info  {diff} bytes differ from the input, out of {len(out_raw)}")
    return ok


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("image", help="stock SC3 V22 .MVA, or a plaintext .bin with --plaintext")
    p.add_argument("-o", "--output")
    p.add_argument("--check", action="store_true",
                   help="report what an image carries, and change nothing")
    p.add_argument("--plaintext", action="store_true",
                   help="operate on a decrypted image; output is for review, not flashing")
    p.add_argument("--no-fader", action="store_true",
                   help="omit the four-fader patch (only for a stock-firmware device)")
    p.add_argument("--no-version-bump", action="store_true",
                   help="skip the temp_codeversion byte; see docs/patch.md")
    p.add_argument("--force", action="store_true",
                   help="plaintext mode: proceed even if the input hash is unexpected")
    p.add_argument("--dry-run", action="store_true",
                   help="build and verify but write nothing")
    args = p.parse_args()
    if args.check:
        sys.exit(cmd_check(args.image))
    if args.plaintext:
        cmd_plaintext(args)
    else:
        cmd_build(args)


if __name__ == "__main__":
    main()
