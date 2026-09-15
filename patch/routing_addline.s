! Source for the two relocated code blocks in the routing patch.
!
! Regenerate the bytes embedded in patch/routing_patch.py with:
!
!     as-new -EB -o routing_addline.o routing_addline.s
!     objcopy -O binary routing_addline.o routing_addline.bin
!
! from an nds32 binutils build. Note the assembler flag is -EB, not
! -mbig-endian, and the comment character is "!" rather than "//".
!
! There is no linker for this target, so the assembler leaves every branch and
! jump in here unresolved, as zero offsets. routing_patch.py resolves them for
! the final addresses. The two absolute jumps out of these blocks are written
! as .word placeholders for the same reason.
!
! Assembling this file is not part of the build. The resolved bytes live in
! routing_patch.py so that building a patched image needs only Python, and this
! file is the record of where they came from.

! Routing patch code blocks. Assembled to get real encodings; the two absolute
! jumps out of these blocks are left as placeholders and filled in by the
! builder, because there is no linker for this target.
!
! Block 1 lives in the router's own dead sum-loop region at 0x01C2AA.
! Block 2 lives in the unreferenced routine at 0x011E66.

	.text

! ---------------------------------------------------------------- block 1
! Entered by a jump that replaces `lbi.gp $r0,[+#-38943]` at 0x01C1D0.
! At that point $fp holds the line-in buffer pointer, or 0 when line-in is
! disabled, and $r9 holds the microphone bus pointer, or 0.
!
! Stash the line pointer in the frame's one unused word. Store 0 instead when
! the microphone bus is absent, because in that case the router aliases the bus
! to the line buffer at 0x01C2A6 and line already reaches every output; adding
! it again downstream would double it.
stash:
	mov55	$r0, $fp
	bnez	$r9, stash_store
	movi55	$r0, #0
stash_store:
	swi37.sp $r0, [+#0x20]
	lbi.gp	$r0, [+#-38943]		! the displaced instruction
	.word	0x48000000		! placeholder: j 0x01C1D4

! ---------------------------------------------------------------- block 2
! Entered by a jump that replaces `addi.gp $r0,#-27100` at 0x01CB08, after the
! last write to the stereo output buffer and before its final filter call.
! $r10 holds that buffer, $r6 holds the frame count, and both are live.
!
! A bare ret guards the host's own entry, exactly as the blip patch does: if the
! deadness analysis is ever wrong, a caller gets a harmless no-op. It is stack
! safe because the original prologue never runs.
host_guard:
	ret5	$lp

addline:				! entry point, 0x011E68
	lwi37.sp $r4, [+#0x20]		! the stashed line pointer
	beqz38	$r4, addline_done	! no line-in, or aliased to the bus
	movi55	$r0, #0
	slli333	$r1, $r6, #1		! halfword count = frames * 2
	beqz38	$r1, addline_done	! empty frame
addline_loop:
	lhs	$r2, [$r10+($r0<<#1)]
	lhs	$r3, [$r4+($r0<<#1)]
	add45	$r2, $r3
	clips	$r2, $r2, #0xf
	sh	$r2, [$r10+($r0<<#1)]
	addi45	$r0, #1
	slts45	$r0, $r1
	bnezs8	addline_loop
addline_done:
	addi.gp	$r0, #-27100		! the displaced instruction
	.word	0x48000000		! placeholder: j 0x01CB0C
