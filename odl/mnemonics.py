"""The names of processor instructions, by architecture: which words of a rule's text name one."""
from __future__ import annotations

import re

_X86 = """
aaa aad aam aas adc add and bextr blsi blsmsk blsr bsf bsr bswap bt btc btr bts bzhi call cbw cdq cdqe clc cld cli cmc
cmp cmpxchg cmpxchg16b cmpxchg8b cpuid cqo cwd cwde dec div hlt idiv imul inc int3 ja jae jb jbe jc jcxz je
jecxz jg jge jl jle jmp jna jnae jnb jnbe jnc jne jng jnge jnl jnle jno jnp jns jnz jo jp jpe jpo jrcxz js jz lahf lea leave
lfence lock lodsb lodsd lodsq lodsw lzcnt mfence mov movabs movbe movs movsb movsd movsq movsw movsx movsxd
movzx mul mulx neg nop not or pause pdep pext pop popad popcnt popfd popfq prefetchnta prefetcht0 prefetcht1 prefetcht2
prefetchw push pushad pushfd pushfq rcl rcr rdtsc rdtscp rep repe repne ret rol ror rorx sahf sal sar sarx sbb scasb scasd scasw
sfence shl shld shlx shr shrd shrx stc std sti stos stosb stosd stosq stosw sub syscall test tzcnt ud2 xadd xchg xlat xor
f2xm1 fabs fadd faddp fchs fclex fcom fcomi fcomip fcomp fcompp fcos fdiv fdivp fdivr fdivrp ffree fiadd ficom ficomp fidiv fidivr
fild fimul fist fistp fisttp fisub fisubr fld fld1 fldcw fldenv fldl2e fldl2t fldlg2 fldln2 fldpi fldz fmul fmulp fnclex fninit
fnstcw fnstenv fnstsw fpatan fprem fprem1 fptan frndint fscale fsin fsincos fsqrt fst fstcw fstp fstsw fsub fsubp fsubr fsubrp
ftst fucom fucomi fucomip fucomp fucompp fwait fxam fxch fxtract fyl2x fyl2xp1 emms
"""
_X86_CC = "a ae b be c e g ge l le na nae nb nbe nc ne ng nge nl nle no np ns nz o p pe po s z".split()
# Vector instructions; each of them also exists with a `v` in front.
_X86_SSE = """
addpd addps addsd addss addsubpd addsubps aesdec aesdeclast aesenc aesenclast aesimc aeskeygenassist andnpd andnps andpd andps
blendpd blendps blendvpd blendvps comisd comiss cvtdq2pd cvtdq2ps cvtpd2dq cvtpd2ps cvtps2dq cvtps2pd cvtsd2si cvtsd2ss cvtsi2sd
cvtsi2ss cvtss2sd cvtss2si cvttpd2dq cvttps2dq cvttsd2si cvttss2si divpd divps divsd divss dppd dpps extractps haddpd haddps
hsubpd hsubps insertps lddqu ldmxcsr maxpd maxps maxsd maxss minpd minps minsd minss movapd movaps movd movddup movdqa movdqu
movhlps movhpd movhps movlhps movlpd movlps movmskpd movmskps movntdq movntdqa movntps movq movshdup movsldup movss movupd movups
mpsadbw mulpd mulps mulsd mulss orpd orps pabsb pabsd pabsw packssdw packsswb packusdw packuswb paddb paddd paddq paddsb paddsw
paddusb paddusw paddw palignr pand pandn pavgb pavgw pblendvb pblendw pclmulqdq pcmpeqb pcmpeqd pcmpeqq pcmpeqw pcmpgtb pcmpgtd
pcmpgtq pcmpgtw pextrb pextrd pextrq pextrw phaddd phaddw phsubd phsubw pinsrb pinsrd pinsrq pinsrw pmaddubsw pmaddwd pmaxsb
pmaxsd pmaxsw pmaxub pmaxud pmaxuw pminsb pminsd pminsw pminub pminud pminuw pmovmskb pmovsxbd pmovsxbq pmovsxbw pmovsxdq
pmovsxwd pmovsxwq pmovzxbd pmovzxbq pmovzxbw pmovzxdq pmovzxwd pmovzxwq pmuldq pmulhrsw pmulhuw pmulhw pmulld pmullw pmuludq por
psadbw pshufb pshufd pshufhw pshuflw psignb psignd psignw pslld pslldq psllq psllw psrad psraw psrld psrldq psrlq psrlw psubb
psubd psubq psubsb psubsw psubusb psubusw psubw ptest punpckhbw punpckhdq punpckhqdq punpckhwd punpcklbw punpckldq punpcklqdq
punpcklwd pxor rcpps rcpss roundpd roundps roundsd roundss rsqrtps rsqrtss shufpd shufps sqrtpd sqrtps sqrtsd sqrtss stmxcsr
subpd subps subsd subss ucomisd ucomiss unpckhpd unpckhps unpcklpd unpcklps xorpd xorps
"""
_X86_AVX = """
vbroadcastf128 vbroadcasti128 vbroadcastsd vbroadcastss vcvtph2ps vcvtps2ph vextractf128 vextracti128 vgatherdps vinsertf128
vinserti128 vmaskmovps vmaskmovpd vpblendd vpbroadcastb vpbroadcastd vpbroadcastq vpbroadcastw vperm2f128 vperm2i128 vpermd
vpermilpd vpermilps vpermpd vpermps vpermq vpgatherdd vpmaskmovd vpmaskmovq vpsllvd vpsllvq vpsravd vpsrlvd vpsrlvq vtestpd
vtestps vzeroall vzeroupper andn
"""
_PPC = """
add addc adde addi addic addis addme addo addze and andc andi andis b bctr bctrl bdnz bdz beq beqlr bf bge bgelr bgt bgtlr bl ble
blelr blr blrl blt bltlr bne bnelr bso bt clrldi clrlslwi clrlwi clrrwi cmpd cmpdi cmpld cmpldi cmplw cmplwi cmpw cmpwi cntlzd
cntlzw crand crandc crclr creqv crmove crnand crnor crnot cror crorc crset crxor dcbf dcbi dcbst dcbt dcbz divd divdu divw divwu
eieio eqv extlwi extrwi extsb extsh extsw fabs fadd fadds fcfid fcmpo fcmpu fctid fctidz fctiw fctiwz fdiv fdivs fmadd fmadds fmr
fmsub fmsubs fmul fmuls fnabs fneg fnmadd fnmadds fnmsub fnmsubs fres frsp frsqrte fsel fsqrt fsqrts fsub fsubs inslwi insrwi isync
lbz lbzu lbzux lbzx ld ldu ldx lfd lfdu lfdx lfs lfsu lfsx lha lhau lhax lhz lhzu lhzux lhzx li lis lmw lvlx lvrx lvx lwa lwarx lwbrx
lwz lwzu lwzux lwzx mcrf mfcr mfctr mflr mfspr mr mtcrf mtctr mtfsf mtlr mtspr mulhd mulhw mulhwu mulld mulli mullw nand neg nop nor
not or orc ori oris ps_add ps_cmpo0 ps_div ps_madd ps_madds0 ps_madds1 ps_merge00 ps_merge01 ps_merge10 ps_merge11 ps_mr ps_msub
ps_mul ps_muls0 ps_muls1 ps_neg ps_nmadd ps_nmsub ps_res ps_rsqrte ps_sel ps_sub ps_sum0 ps_sum1 psq_l psq_lu psq_lx psq_st psq_stu
psq_stx rldicl rldicr rldimi rlwimi rlwinm rlwnm rotlwi rotrwi sc slw slwi sraw srawi srw srwi stb stbu stbux stbx std stdu stdx stfd
stfdu stfdx stfiwx stfs stfsu stfsx sth sthu sthx stmw stvx stw stwbrx stwcx stwu stwux stwx sub subc subf subfc subfe subfic subfme
subfze subi subic subis sync tw twi vaddfp vand vmaddfp vmrghw vmrglw vmulfp128 vor vperm vspltisw vspltw vsubfp vxor xor xori xoris
"""
_MIPS = """
abs add addi addiu addu and andi b bal bc1f bc1fl bc1t bc1tl beq beql beqz bge bgez bgezal bgezl bgt bgtz bgtzl ble blez blezl blt bltz
bltzal bltzl bne bnel bnez break cfc1 ctc1 cvt dadd daddiu daddu div divu dmfc1 dmtc1 dsll dsra dsrl dsubu j jal jalr jr la lb lbu ld
ldc1 ldl ldr lh lhu li ll lq lui lw lwc1 lwl lwr madd mfc0 mfc1 mfhi mflo mov move movf movn movt movz mtc0 mtc1 mthi mtlo mul mult
multu neg negu nop nor not or ori pref rem remu sb sc sd sdc1 sdl sdr sh sll sllv slt slti sltiu sltu sq sqrt sra srav srl srlv sub
subu sw swc1 swl swr sync syscall trunc xor xori
"""
_ARM = """
adc add adds adr and ands asr asrs b bcc bcs beq bge bgt bhi bhs bic bics bl ble blo bls blt blx bmi bne bpl bvc bvs bx cbnz cbz clz cmn
cmp eor eors it ite itt ldm ldmfd ldmia ldr ldrb ldrd ldrh ldrsb ldrsh lsl lsls lsr lsrs mla mls mov movs movt movw mrs msr mul muls mvn
mvns neg negs nop orn orr orrs pop push rev ror rors rsb rsbs rsc sbc sbcs sbfx sdiv smlal smull stm stmfd stmia stmdb str strb strd strh
sub subs swi sxtb sxth teq tst ubfx udiv umlal umull uxtb uxth vabs vadd vcmp vcmpe vcvt vdiv vldm vldr vmla vmls vmov vmrs vmul vneg
vpop vpush vsqrt vstm vstr vsub addne addeq moveq movne movgt movge movlt movle bxeq bxne ldreq ldrne streq strne popeq popne
"""
_ARM64 = """
adc add adds adr adrp and ands asr b bfi bfxil bic bics bl blr br cbnz cbz ccmn ccmp cinc cinv clz cmn cmp cneg csel cset csetm csinc
csinv csneg dup eon eor ext extr fabs fadd fccmp fcmp fcmpe fcsel fcvt fcvtas fcvtms fcvtzs fcvtzu fdiv fmadd fmax fmaxnm fmin fminnm
fmla fmls fmov fmsub fmul fneg fnmadd fnmsub fnmul frinta frintm frintn frintp frintz frsqrte fsqrt fsub ins ld1 ld1r ld2 ldar ldaxr
ldp ldpsw ldr ldrb ldrh ldrsb ldrsh ldrsw ldur ldurb ldurh ldxr lsl lsr madd mneg mov movi movk movn movz msub mul mvn neg negs ngc nop
orn orr rbit ret rev ror sbc sbfiz sbfx scvtf sdiv shl smaddl smulh smull sshll sshr st1 st2 stlr stlxr stp str strb strh stur sturb
sturh stxr sub subs svc sxtb sxth sxtw tbnz tbz tst ubfiz ubfx ucvtf udiv umaddl umov umulh umull ushll ushr uxtb uxth zip1 zip2
b.eq b.ne b.hs b.lo b.cs b.cc b.mi b.pl b.vs b.vc b.hi b.ls b.ge b.lt b.gt b.le b.al
"""
_SH4 = """
add addc addv and bf bf.s bra braf bsr bsrf bt bt.s clrmac clrt cmp div0s div0u div1 dmuls.l dmulu.l dt exts.b exts.w extu.b extu.w
fabs fadd fcmp fcnvds fcnvsd fdiv fipr fldi0 fldi1 flds float fmac fmov fmov.s fmul fneg frchg fschg fsqrt fsts fsub ftrc ftrv jmp jsr
ldc ldc.l lds lds.l mac.l mov mov.b mov.l mov.w mova movca.l movt mul.l muls.w mulu.w neg negc nop not ocbwb or pref rotcl rotcr rotl
rotr rts sett shad shal shar shld shll shll16 shll2 shll8 shlr shlr16 shlr2 shlr8 stc stc.l sts sts.l sub subc swap.b swap.w tst xor xtrct
"""
_M68K = """
abcd add adda addi addq addx and andi asl asr bcc bchg bclr beq bge bgt bhi ble bls blt bmi bne bpl bra bset bsr btst bvc bvs chk clr cmp
cmpa cmpi cmpm dbf dbra divs divu eor eori exg ext extb illegal jmp jsr lea link lsl lsr move movea movem movep moveq muls mulu nbcd neg
negx nop not or ori pea reset rol ror roxl roxr rte rtr rts sbcd scc scs seq sf sge sgt shi sle sls slt smi sne spl st stop sub suba
subi subq subx swap tas trap tst unlk
"""


def _x86() -> frozenset[str]:
    sse = _X86_SSE.split()
    fma = {f"vf{sign}m{op}{order}{kind}" for sign in ("", "n") for op in ("add", "sub") for order in ("132", "213", "231")
           for kind in ("ss", "sd", "ps", "pd")}
    cmps = {f"{v}cmp{c}{k}" for v in ("", "v") for c in ("eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord", "gt", "ge", "")
            for k in ("ss", "sd", "ps", "pd") if c or v or k != "sd"}
    return frozenset([*_X86.split(), *(p + c for p in ("cmov", "set") for c in _X86_CC), *sse, *("v" + s for s in sse),
                      *_X86_AVX.split(), *fma, *cmps])


_NAMES: dict[str, frozenset[str]] = {
    "x86": _x86(), "ppc": frozenset(_PPC.split()), "mips": frozenset(_MIPS.split()), "arm": frozenset(_ARM.split()),
    "arm64": frozenset(_ARM64.split()), "sh4": frozenset(_SH4.split()), "m68k": frozenset(_M68K.split()),
}
_NAMES["x64"] = _NAMES["x86"]
_ALIAS = {"aarch64": "arm64", "powerpc": "ppc", "thumb": "arm"}
# The same instruction under two names.
_SAME = {
    "jz": "je", "jnz": "jne", "jnae": "jb", "jc": "jb", "jnb": "jae", "jnc": "jae", "jna": "jbe", "jnbe": "ja", "jnge": "jl", "jnl": "jge",
    "jng": "jle", "jnle": "jg", "sal": "shl", "retn": "ret", "fatret": "ret", "rex_jmp": "jmp", "movabs": "mov", "callq": "call", "retq": "ret", "movsdx": "movsd",
}
for _c, _to in {"z": "e", "nz": "ne", "nae": "b", "c": "b", "nb": "ae", "nc": "ae", "na": "be", "nbe": "a", "nge": "l", "nl": "ge", "ng": "le",
                "nle": "g"}.items():
    _SAME["set" + _c], _SAME["cmov" + _c] = "set" + _to, "cmov" + _to


def names(arch: str) -> frozenset[str]:
    """Every instruction name known for an architecture; none for one that is not."""
    return _NAMES.get(_ALIAS.get(arch, arch), frozenset())


def mnemonic(word: str, arch: str) -> str:
    """The instruction a word names, under the one name used here, or "" when it names none."""
    known, w = names(arch), word.lower()
    if arch in ("x86", "x64"):
        w = _SAME.get(w, w)
    if w in known:
        return w
    if arch in ("ppc", "sh4", "m68k", "mips", "arm64") and w.rstrip(".+-") in known:      # `rlwinm.`, `beq+`
        return w.rstrip(".+-")
    head = w.split(".", 1)[0]       # `move.l`, `add.s`, `cvt.s.w`
    return head if arch in ("m68k", "mips", "arm") and head in known else ""


def table() -> dict[str, dict[str, str]]:
    """What `mnemonic` knows, for the diff page, which compares instructions in the browser."""
    return {"names": {arch: " ".join(sorted(known)) for arch, known in _NAMES.items() if arch != "x64"}, "alias": {**_ALIAS, "x64": "x86"}, "same": _SAME}


_WORD = re.compile(r"(?<![\w?@$])[a-z][a-z0-9_.]*[a-z0-9](?![\w@$])")


def named_in(text: str, arch: str) -> set[str]:
    """The instructions a text names."""
    return {m for w in _WORD.findall(text.lower()) for m in [mnemonic(w, arch)] if m}
