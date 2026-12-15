// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import me.jiuyang.stdlib.*
import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*
import java.lang.foreign.Arena
import org.llvm.mlir.scalalib.capi.ir.{Block, Context}

class FpuRequest extends Bundle:
  val op = Aligned(UInt(5))
  val rm = Aligned(UInt(3))
  val a = Aligned(UInt(32))
  val b = Aligned(UInt(32))
  val c = Aligned(UInt(32))

class FpuResponse extends Bundle:
  val data = Aligned(UInt(32))
  val flags = Aligned(UInt(5)) // {NV, DZ, OF, UF, NX}

class FpuIO(p: Parameters) extends HWBundle(p):
  val clock = Flipped(Clock())
  val reset = Flipped(Reset())
  val cancel = Flipped(Bool())
  val request = Flipped(Decoupled(new FpuRequest))
  val response = Aligned(Decoupled(new FpuResponse))

object FpuOp:
  val FADD    = 0
  val FSUB    = 1
  val FMUL    = 2
  val FDIV    = 3
  val FSQRT   = 4
  val FMADD   = 5
  val FMSUB   = 6
  val FNMSUB  = 7
  val FNMADD  = 8
  val FSGNJ   = 9
  val FSGNJN  = 10
  val FSGNJX  = 11
  val FMIN    = 12
  val FMAX    = 13
  val FEQ     = 14
  val FLT     = 15
  val FLE     = 16
  val FCLASS  = 17
  val FMVXW   = 18
  val FMVWX   = 19
  val FCVTWS  = 20
  val FCVTWUS = 21
  val FCVTSW  = 22
  val FCVTSWU = 23

@generator
object Fpu extends Generator[Parameters, UnitLayers, FpuIO, UnitProbe]:
  override def moduleName(p: Parameters): String = "DitDahE2Fpu"

  // Leading-zero counter for unsigned bit vectors of width w.
  private def lzc(bits: Referable[Bits], w: Int, outW: Int)
      (using Arena, Context, Block, InstanceContext): Wire[UInt] =
    val res = Wire(UInt(outW))
    res := w.U(outW)
    for i <- 0 until w do
      when(bits.bit(i)) { res := (w - 1 - i).U(outW) }
    res

  private def unpackAndNorm(word: Referable[UInt])
      (using Arena, Context, Block, InstanceContext):
      (Referable[Bool], Referable[SInt], Referable[UInt], Referable[Bool], Referable[Bool], Referable[Bool], Referable[Bool], Referable[Bool]) =
    val b = word.asBits
    val sign = b.bit(31)
    val expRaw = b.bits(30, 23).asUInt
    val frac = b.bits(22, 0).asUInt
    val expZero = expRaw === 0.U(8)
    val expAll1 = expRaw === 0xff.U(8)
    val fracZero = frac === 0.U(23)
    val isZero = expZero & fracZero
    val isSub = expZero & !fracZero
    val isInf = expAll1 & fracZero
    val isNan = expAll1 & !fracZero
    val isSnan = isNan & !b.bit(22)
    val subLz = lzc(frac.asBits, 23, 5) // 0..22 for non-zero frac; shift by subLz+1 puts MSB at bit 23
    val subShift = (subLz + 1.U(5)).asBits.bits(4, 0).asUInt
    val subSig = ((0.B(1) ## frac.asBits).asUInt << subShift).asBits.bits(23, 0).asUInt
    val normSig = (1.B(1) ## frac.asBits).asUInt
    val sig = isZero.?(0.U(24), isSub.?(subSig, normSig))
    val normExp = ((0.B(3) ## expRaw.asBits).asSInt - 127.S(11)).asBits.bits(10, 0).asSInt
    val subExp = ((-126).S(11) - (0.B(6) ## subShift.asBits).asSInt).asBits.bits(10, 0).asSInt
    val exp = isSub.?(subExp, normExp)
    (sign, exp, sig, isZero, isInf, isNan, isSnan, isSub)

  // Compute rounding increment for (sign, lsb, roundBit, stickyBit, rm).
  private def roundIncrement(sign: Referable[Bool], lsb: Referable[Bool],
      roundBit: Referable[Bool], stickyBit: Referable[Bool], rm: Referable[UInt])
      (using Arena, Context, Block, InstanceContext): Referable[Bool] =
    val inexact = roundBit | stickyBit
    val rne = (rm === 0.U(3)) & roundBit & (stickyBit | lsb)
    val rdn = (rm === 2.U(3)) & sign & inexact
    val rup = (rm === 3.U(3)) & !sign & inexact
    val rmm = (rm === 4.U(3)) & roundBit
    rne | rdn | rup | rmm

  // Right-shift a vector of width w by sh (unsigned) preserving sticky bit in bit 0.
  private def shiftRightSticky(v: Referable[UInt], w: Int, sh: Referable[UInt], shW: Int)
      (using Arena, Context, Block, InstanceContext): (Referable[UInt], Referable[Bool]) =
    val clamped = (sh >= w.U(shW)).?(w.U(shW), sh)
    val shifted = (v >> clamped).asBits.bits(w - 1, 0).asUInt
    val ones = ((BigInt(1) << w) - 1).U(w)
    val keepMask = (sh >= w.U(shW)).?(ones, ((1.U(w) << clamped).asBits.bits(w - 1, 0).asUInt - 1.U(w)).asBits.bits(w - 1, 0).asUInt)
    val lost = (v.asBits & keepMask.asBits) =/= 0.B(w)
    (shifted, lost)

  def architecture(p: Parameters) =
    val io = summon[Interface[FpuIO]]
    given ClockScope = ClockScope.posedge(io.clock)
    given ResetScope = ResetScope.syncActiveHigh(io.reset)

    val qNan = 0x7fc00000L.U(32)

    // States:
    // 0 = IDLE
    // 1 = MUL (iterative 8-bit/cycle 24x24 -> 48-bit multiply, 3 cycles)
    // 2 = FMA_ALIGN (align sigC vs prod into 76-bit accumulators)
    // 3 = FMA_ADD (effective add/sub + magnitude/sign)
    // 4 = FMA_NORM (LZC + shift -> 26-bit {mant24, R, S} + unbiased exp)
    // 5 = DIV_ITER (25-cycle restoring radix-2 division)
    // 6 = SQRT_ITER (25-cycle digit-recurrence square root)
    // 7 = ROUND_PACK (shared subnormal shift, rounding, tininess-after-rounding, overflow, pack)
    // 8 = DONE (response valid)
    val stIdle      = 0.U(4)
    val stMul       = 1.U(4)
    val stFmaAlign  = 2.U(4)
    val stFmaAdd    = 3.U(4)
    val stFmaNorm   = 4.U(4)
    val stDivIter   = 5.U(4)
    val stSqrtIter  = 6.U(4)
    val stRoundPack = 7.U(4)
    val stDone      = 8.U(4)

    val state = RegInit(stIdle)
    val rmReg = RegInit(0.U(3))
    val outData = RegInit(0.U(32))
    val outFlags = RegInit(0.U(5))

    // Shared normalized operand / working registers
    val sigAReg = RegInit(0.U(24))
    val sigBReg = RegInit(0.U(24))
    val sigCReg = RegInit(0.U(24))
    val expPReg = RegInit(0.S(11))
    val expCReg = RegInit(0.S(11))
    val prodSignReg = RegInit(false.B)
    val cSignReg = RegInit(false.B)
    val prodZeroReg = RegInit(false.B)
    val cZeroReg = RegInit(false.B)

    // Iterative multiplier state (3 cycles x 8 bits)
    val mulAcc = RegInit(0.U(48))
    val mulStep = RegInit(0.U(5))

    // FMA align / add / norm registers
    val accPReg = RegInit(0.U(77))
    val accCReg = RegInit(0.U(77))
    val baseExpReg = RegInit(0.S(11))
    val effSubReg = RegInit(false.B)
    val magReg = RegInit(0.U(77))
    val resSignReg = RegInit(false.B)

    // Div / Sqrt iterative registers
    val iterRem = RegInit(0.U(28))
    val iterRoot = RegInit(0.U(26))
    val iterRad = RegInit(0.U(50))

    // Shared Round/Pack inputs: {mant24[25:2], roundBit[1], stickyBit[0]} and unbiased exp
    val packSig26 = RegInit(0.U(26))
    val packExp = RegInit(0.S(11))
    val packSign = RegInit(false.B)

    io.request.ready := state === stIdle
    io.response.valid := state === stDone
    io.response.bits.data := outData
    io.response.bits.flags := outFlags

    // Combinational unpack of request inputs (used only on IDLE fire)
    val req = io.request.bits
    val op = req.op
    val isAdd = op === FpuOp.FADD.U(5)
    val isSub = op === FpuOp.FSUB.U(5)
    val isMul = op === FpuOp.FMUL.U(5)
    val isDiv = op === FpuOp.FDIV.U(5)
    val isSqrt = op === FpuOp.FSQRT.U(5)
    val isFmadd = op === FpuOp.FMADD.U(5)
    val isFmsub = op === FpuOp.FMSUB.U(5)
    val isFnmsub = op === FpuOp.FNMSUB.U(5)
    val isFnmadd = op === FpuOp.FNMADD.U(5)
    val isFmaGroup = isAdd | isSub | isMul | isFmadd | isFmsub | isFnmsub | isFnmadd
    val isFsgnj = op === FpuOp.FSGNJ.U(5)
    val isFsgnjn = op === FpuOp.FSGNJN.U(5)
    val isFsgnjx = op === FpuOp.FSGNJX.U(5)
    val isFmin = op === FpuOp.FMIN.U(5)
    val isFmax = op === FpuOp.FMAX.U(5)
    val isFeq = op === FpuOp.FEQ.U(5)
    val isFlt = op === FpuOp.FLT.U(5)
    val isFle = op === FpuOp.FLE.U(5)
    val isFclass = op === FpuOp.FCLASS.U(5)
    val isFmvxw = op === FpuOp.FMVXW.U(5)
    val isFmvwx = op === FpuOp.FMVWX.U(5)
    val isFcvtws = op === FpuOp.FCVTWS.U(5)
    val isFcvtwus = op === FpuOp.FCVTWUS.U(5)
    val isFcvtsw = op === FpuOp.FCVTSW.U(5)
    val isFcvtswu = op === FpuOp.FCVTSWU.U(5)

    // For FMA group, map operands (a, b, c) into unified (opA, opB, opC, negProd, negC).
    val mulZeroSign = req.a.asBits.bit(31) ^ req.b.asBits.bit(31)
    val opAWord = req.a
    val opBWord = (isAdd | isSub).?(0x3f800000L.U(32), req.b)
    val opCWord = (isAdd | isSub).?(req.b, isMul.?((mulZeroSign.asBits ## 0.B(31)).asUInt, req.c))
    val negProd = isFnmsub | isFnmadd
    val negC = isSub | isFmsub | isFnmadd

    val (aSign, aExp, aSig, aZero, aInf, aNan, aSnan, aSub) = unpackAndNorm(opAWord)
    val (bSign, bExp, bSig, bZero, bInf, bNan, bSnan, _)    = unpackAndNorm(opBWord)
    val (cSignRaw, cExp, cSig, cZero, cInf, cNan, cSnan, _) = unpackAndNorm(opCWord)

    // Raw b classification for non-FMA ops (fmin/fmax/feq/flt/fle/fdiv) where b is req.b
    val bRawBits = req.b.asBits
    val bRawSign = bRawBits.bit(31)
    val bRawExp0 = bRawBits.bits(30, 23) === 0.B(8)
    val bRawExp1 = bRawBits.bits(30, 23) === 0xff.B(8)
    val bRawFrac0 = bRawBits.bits(22, 0) === 0.B(23)
    val bRawZero = bRawExp0 & bRawFrac0
    val bRawNan = bRawExp1 & !bRawFrac0
    val bRawSnan = bRawNan & !bRawBits.bit(22)

    val aMag31 = req.a.asBits.bits(30, 0).asUInt
    val bMag31 = req.b.asBits.bits(30, 0).asUInt
    val aLtB = (aSign =/= bRawSign).?(aSign, aSign.?(aMag31 > bMag31, aMag31 < bMag31))
    val bothZero = aZero & bRawZero
    val aEqB = (req.a === req.b) | bothZero

    // Fast 1-cycle path computation (for FSGNJ, FMIN/FMAX, FCMP, FCLASS, FMV, FCVT.W/WU.S)
    val fastResult = Wire(UInt(32))
    val fastFlags = Wire(UInt(5))
    fastResult := 0.U(32)
    fastFlags := 0.U(5)

    // FSGNJ*
    val sgnBit = isFsgnj.?(bRawSign, isFsgnjn.?(!bRawSign, aSign ^ bRawSign))
    when(isFsgnj | isFsgnjn | isFsgnjx) {
      fastResult := (sgnBit.asBits ## req.a.asBits.bits(30, 0)).asUInt
    }
    // FMV
    when(isFmvxw | isFmvwx) { fastResult := req.a }
    // FCLASS
    val aNorm = !aZero & !aSub & !aInf & !aNan
    val classMask = (0.B(22) ##
      (aNan & !aSnan).asBits ## aSnan.asBits ##
      (!aSign & aInf).asBits ## (!aSign & aNorm).asBits ## (!aSign & aSub).asBits ## (!aSign & aZero).asBits ##
      (aSign & aZero).asBits ## (aSign & aSub).asBits ## (aSign & aNorm).asBits ## (aSign & aInf).asBits).asUInt
    when(isFclass) { fastResult := classMask }
    // FMIN / FMAX
    when(isFmin | isFmax) {
      val nv = aSnan | bRawSnan
      fastFlags := (nv.asBits ## 0.B(4)).asUInt
      val pickA = (aNan & bRawNan).?(false.B,
        aNan.?(false.B, bRawNan.?(true.B,
          bothZero.?(isFmin.?(aSign, !aSign), isFmin.?(aLtB, !aLtB)))))
      fastResult := (aNan & bRawNan).?(qNan, pickA.?(req.a, req.b))
    }
    // FEQ / FLT / FLE
    when(isFeq | isFlt | isFle) {
      val anyNan = aNan | bRawNan
      val nv = isFeq.?(aSnan | bRawSnan, anyNan)
      val cmp = isFeq.?(aEqB, isFlt.?(!bothZero & aLtB, aEqB | aLtB))
      fastResult := (0.B(31) ## (!anyNan & cmp).asBits).asUInt
      fastFlags := (nv.asBits ## 0.B(4)).asUInt
    }
    // FCVT.W.S / FCVT.WU.S
    when(isFcvtws | isFcvtwus) {
      val unsigned = isFcvtwus
      val expRaw = req.a.asBits.bits(30, 23).asUInt
      val fracRaw = req.a.asBits.bits(22, 0).asUInt
      val sig24 = (1.B(1) ## fracRaw.asBits).asUInt
      val maxPos = unsigned.?(0xffffffffL.U(32), 0x7fffffffL.U(32))
      val maxNeg = unsigned.?(0.U(32), 0x80000000L.U(32))
      val specialOob = aNan | aInf | (expRaw >= 159.U(8))
      val ltHalf = expRaw < 126.U(8)
      val eqHalf = expRaw === 126.U(8)
      val ge150 = expRaw >= 150.U(8)
      val lsh = (expRaw - 150.U(8)).asBits.bits(3, 0).asUInt
      val rsh = (150.U(8) - expRaw).asBits.bits(4, 0).asUInt
      val (rshifted, rLost) = shiftRightSticky((sig24.asBits ## 0.B(1)).asUInt, 25, rsh, 5)
      // sig24 << 1 shifted right by rsh: bit 0 is roundBit, rLost is sticky!
      val rInt = rshifted.asBits.bits(24, 1).asUInt
      val rRnd = rshifted.asBits.bit(0)
      val lInt = ((0.B(9) ## sig24.asBits).asUInt << lsh).asBits.bits(32, 0).asUInt
      val intMag = (ltHalf | eqHalf).?(0.U(33), ge150.?(lInt, (0.B(9) ## rInt.asBits).asUInt))
      val rndBit = ltHalf.?(false.B, eqHalf.?(true.B, ge150.?(false.B, rRnd)))
      val stkBit = ltHalf.?(!aZero, eqHalf.?(fracRaw =/= 0.U(23), ge150.?(false.B, rLost)))
      val inx = rndBit | stkBit
      val inc = roundIncrement(aSign, intMag.asBits.bit(0), rndBit, stkBit, req.rm)
      val rounded = (intMag + inc.?(1.U(33), 0.U(33))).asBits.bits(32, 0).asUInt
      val negRounded = (0.U(33) - rounded).asBits.bits(31, 0).asUInt
      val oobUnsigned = (aSign & (rounded =/= 0.U(33))) | (!aSign & rounded.asBits.bit(32))
      val oobSigned = (!aSign & (rounded > 0x7fffffffL.U(33))) | (aSign & (rounded > 0x80000000L.U(33)))
      val oob = specialOob | unsigned.?(oobUnsigned, oobSigned)
      val clampVal = (aNan | !aSign).?(maxPos, maxNeg)
      val normalVal = aSign.?(negRounded, rounded.asBits.bits(31, 0).asUInt)
      fastResult := aZero.?(0.U(32), oob.?(clampVal, normalVal))
      fastFlags := aZero.?(0.U(5), oob.?(0x10.U(5), inx.?(1.U(5), 0.U(5))))
    }

    val isFastOp = isFsgnj | isFsgnjn | isFsgnjx | isFmin | isFmax | isFeq | isFlt | isFle |
      isFclass | isFmvxw | isFmvwx | isFcvtws | isFcvtwus

    // Start handshake (IDLE)
    when(io.request.valid & io.request.ready) {
      rmReg := req.rm
      when(isFastOp) {
        outData := fastResult
        outFlags := fastFlags
        state := stDone
      }.otherwise {
        when(isFcvtsw | isFcvtswu) {
          val sign = isFcvtsw & req.a.asBits.bit(31)
          val mag = sign.?((0.U(32) - req.a).asBits.bits(31, 0).asUInt, req.a)
          when(mag === 0.U(32)) {
            outData := 0.U(32)
            outFlags := 0.U(5)
            state := stDone
          }.otherwise {
            val lz = lzc(mag.asBits, 32, 6)
            val norm = (mag << lz).asBits.bits(31, 0).asUInt
            val mant24 = norm.asBits.bits(31, 8)
            val rBit = norm.asBits.bit(7)
            val sBit = norm.asBits.bits(6, 0) =/= 0.B(7)
            packSign := sign
            packExp := (31.S(11) - (0.B(5) ## lz.asBits).asSInt).asBits.bits(10, 0).asSInt
            packSig26 := (mant24 ## rBit.asBits ## sBit.asBits).asUInt
            state := stRoundPack
          }
        }.otherwise {
          when(isFmaGroup) {
            val prodSign = (aSign ^ bSign) ^ negProd
            val cSign = cSignRaw ^ negC
            val invProd = (aInf & bZero) | (aZero & bInf)
            val prodInf = (aInf | bInf) & !invProd
            val prodZero = (aZero | bZero) & !invProd
            val anyNan = aNan | bNan | cNan
            val anySnan = aSnan | bSnan | cSnan
            val invInfSub = !anyNan & prodInf & cInf & (prodSign =/= cSign)
            when(anyNan | invProd | invInfSub) {
              outData := qNan
              outFlags := ((anySnan | invProd | invInfSub).asBits ## 0.B(4)).asUInt
              state := stDone
            }.otherwise {
              when(prodInf | cInf) {
                val infSign = prodInf.?(prodSign, cSign)
                outData := (infSign.asBits ## 0xff.B(8) ## 0.B(23)).asUInt
                outFlags := 0.U(5)
                state := stDone
              }.otherwise {
                when(prodZero & cZero) {
                  val zSign = (prodSign === cSign).?(prodSign, req.rm === 2.U(3))
                  outData := (zSign.asBits ## 0.B(31)).asUInt
                  outFlags := 0.U(5)
                  state := stDone
                }.otherwise {
                  sigAReg := aSig
                  sigBReg := bSig
                  sigCReg := cSig
                  expPReg := (aExp + bExp).asBits.bits(10, 0).asSInt
                  expCReg := cExp
                  prodSignReg := prodSign
                  cSignReg := cSign
                  prodZeroReg := prodZero
                  cZeroReg := cZero
                  when(prodZero) {
                    mulAcc := 0.U(48)
                    state := stFmaAlign
                  }.otherwise {
                    when(isAdd | isSub) {
                      mulAcc := (0.B(1) ## aSig.asBits ## 0.B(23)).asUInt
                      state := stFmaAlign
                    }.otherwise {
                      mulAcc := 0.U(48)
                      mulStep := 0.U(5)
                      state := stMul
                    }
                  }
                }
              }
            }
          }.otherwise {
            when(isDiv) {
              val dSign = aSign ^ bSign
              val anyNan = aNan | bNan
              val anySnan = aSnan | bSnan
              val invDiv = (aInf & bInf) | (aZero & bZero)
              when(anyNan | invDiv) {
                outData := qNan
                outFlags := ((anySnan | invDiv).asBits ## 0.B(4)).asUInt
                state := stDone
              }.otherwise {
                when(aInf) {
                  outData := (dSign.asBits ## 0xff.B(8) ## 0.B(23)).asUInt
                  outFlags := 0.U(5)
                  state := stDone
                }.otherwise {
                  when(bZero) {
                    outData := (dSign.asBits ## 0xff.B(8) ## 0.B(23)).asUInt
                    outFlags := 0x08.U(5)
                    state := stDone
                  }.otherwise {
                    when(aZero | bInf) {
                      outData := (dSign.asBits ## 0.B(31)).asUInt
                      outFlags := 0.U(5)
                      state := stDone
                    }.otherwise {
                      val ge = aSig >= bSig
                      val initNum = ge.?((0.B(4) ## aSig.asBits).asUInt, (0.B(3) ## aSig.asBits ## 0.B(1)).asUInt)
                      val qExp = (aExp - bExp - ge.?(0.S(11), 1.S(11))).asBits.bits(10, 0).asSInt
                      packSign := dSign
                      packExp := qExp
                      sigBReg := bSig
                      iterRem := (initNum - (0.B(4) ## bSig.asBits).asUInt).asBits.bits(27, 0).asUInt
                      iterRoot := 1.U(26)
                      mulStep := 24.U(5)
                      state := stDivIter
                    }
                  }
                }
              }
            }.otherwise {
              when(isSqrt) {
                when(aNan) {
                  outData := qNan
                  outFlags := (aSnan.asBits ## 0.B(4)).asUInt
                  state := stDone
                }.otherwise {
                  when(aZero) {
                    outData := req.a
                    outFlags := 0.U(5)
                    state := stDone
                  }.otherwise {
                    when(aSign) {
                      outData := qNan
                      outFlags := 0x10.U(5)
                      state := stDone
                    }.otherwise {
                      when(aInf) {
                        outData := req.a
                        outFlags := 0.U(5)
                        state := stDone
                      }.otherwise {
                        val expOdd = aExp.asBits.bit(0)
                        val sExp = (aExp >> 1.U(1)).asBits.bits(10, 0).asSInt
                        val rad50 = expOdd.?((aSig.asBits ## 0.B(26)).asUInt, (0.B(1) ## aSig.asBits ## 0.B(25)).asUInt)
                        packSign := false.B
                        packExp := sExp
                        iterRad := rad50
                        iterRem := 0.U(28)
                        iterRoot := 0.U(26)
                        mulStep := 25.U(5)
                        state := stSqrtIter
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }

    // Iterative 8-bit/cycle 24x24 -> 48-bit multiplier (3 cycles, very low logic depth!)
    when(state === stMul) {
      val chunk = (mulStep === 0.U(5)).?(sigBReg.asBits.bits(7, 0).asUInt,
        (mulStep === 1.U(5)).?(sigBReg.asBits.bits(15, 8).asUInt, sigBReg.asBits.bits(23, 16).asUInt))
      val partial32 = (sigAReg * chunk).asBits.bits(31, 0).asUInt
      val shifted48 = (mulStep === 0.U(5)).?((0.B(16) ## partial32.asBits).asUInt,
        (mulStep === 1.U(5)).?((0.B(8) ## partial32.asBits ## 0.B(8)).asUInt, (partial32.asBits ## 0.B(16)).asUInt))
      mulAcc := (mulAcc + shifted48).asBits.bits(47, 0).asUInt
      when(mulStep === 2.U(5)) {
        state := stFmaAlign
      }.otherwise {
        mulStep := (mulStep + 1.U(5)).asBits.bits(4, 0).asUInt
      }
    }

    // FMA Align stage: align prod[47:0] and sigC[23:0] into 77-bit unsigned accumulators.
    when(state === stFmaAlign) {
      val diff = (expPReg - expCReg).asBits.bits(10, 0).asSInt
      val cDom = prodZeroReg | (!cZeroReg & (diff < (-26).S(11)))
      val pDom = cZeroReg | (!prodZeroReg & (diff > 49.S(11)))
      val rsh = (diff + 26.S(11)).asBits.bits(6, 0).asUInt
      val cWide = (0.B(2) ## sigCReg.asBits ## 0.B(51)).asUInt // sigC[23] at bit 74
      val (cShifted, cLost) = shiftRightSticky(cWide, 77, rsh, 7)
      val cAligned = (cShifted.asBits | (0.B(76) ## cLost.asBits)).asUInt
      val pAligned = (0.B(27) ## mulAcc.asBits ## 0.B(2)).asUInt // prod[46] at bit 48

      when(cDom) {
        accCReg := cWide
        accPReg := prodZeroReg.?(0.U(77), 1.U(77))
        baseExpReg := (expCReg + 1.S(11)).asBits.bits(10, 0).asSInt
      }.otherwise {
        when(pDom) {
          accPReg := pAligned
          accCReg := cZeroReg.?(0.U(77), 1.U(77))
          baseExpReg := (expPReg + 27.S(11)).asBits.bits(10, 0).asSInt
        }.otherwise {
          accPReg := pAligned
          accCReg := cAligned
          baseExpReg := (expPReg + 27.S(11)).asBits.bits(10, 0).asSInt
        }
      }
      effSubReg := prodSignReg ^ cSignReg
      state := stFmaAdd
    }

    // FMA Add/Sub stage
    when(state === stFmaAdd) {
      val sum = (accPReg + accCReg).asBits.bits(76, 0).asUInt
      val pGeC = accPReg >= accCReg
      val diffMag = pGeC.?((accPReg - accCReg).asBits.bits(76, 0).asUInt,
        (accCReg - accPReg).asBits.bits(76, 0).asUInt)
      val mag = effSubReg.?(diffMag, sum)
      val sign = effSubReg.?(pGeC.?(prodSignReg, cSignReg), prodSignReg)
      when(mag === 0.U(77)) {
        // Exact cancellation -> +0.0 except RDN (-0.0)
        outData := ((rmReg === 2.U(3)).asBits ## 0.B(31)).asUInt
        outFlags := 0.U(5)
        state := stDone
      }.otherwise {
        magReg := mag
        resSignReg := sign
        state := stFmaNorm
      }
    }

    // FMA Normalize stage (LZC + left shift of 77-bit magnitude -> 26-bit {mant24, R, S})
    when(state === stFmaNorm) {
      val lz = lzc(magReg.asBits, 77, 7)
      val norm = (magReg << lz).asBits.bits(76, 0).asUInt
      val mant24 = norm.asBits.bits(76, 53)
      val rBit = norm.asBits.bit(52)
      val sBit = norm.asBits.bits(51, 0) =/= 0.B(52)
      // bit 75 has weight 2^baseExpReg -> bit 76 has weight 2^(baseExpReg+1)
      packExp := (baseExpReg + 1.S(11) - (0.B(4) ## lz.asBits).asSInt).asBits.bits(10, 0).asSInt
      packSig26 := (mant24 ## rBit.asBits ## sBit.asBits).asUInt
      packSign := resSignReg
      state := stRoundPack
    }

    // Iterative restoring radix-2 division (24 steps -> 25-bit quotient + sticky)
    when(state === stDivIter) {
      val rem2 = (iterRem.asBits.bits(26, 0) ## 0.B(1)).asUInt
      val divExt = (0.B(4) ## sigBReg.asBits).asUInt
      val ge = rem2 >= divExt
      val nextRem = ge.?((rem2 - divExt).asBits.bits(27, 0).asUInt, rem2)
      val nextQ = (iterRoot.asBits.bits(24, 0) ## ge.asBits).asUInt
      iterRem := nextRem
      iterRoot := nextQ
      when(mulStep === 1.U(5)) {
        val stk = nextRem =/= 0.U(28)
        packSig26 := (nextQ.asBits.bits(24, 0) ## stk.asBits).asUInt
        state := stRoundPack
      }.otherwise {
        mulStep := (mulStep - 1.U(5)).asBits.bits(4, 0).asUInt
      }
    }

    // Iterative digit-recurrence square root (25 steps -> 25-bit root + sticky)
    when(state === stSqrtIter) {
      val remNext = (iterRem.asBits.bits(25, 0) ## iterRad.asBits.bits(49, 48)).asUInt
      val trial = (iterRoot.asBits.bits(25, 0) ## 0.B(1) ## 1.B(1)).asUInt // (root << 2) | 1
      val ge = remNext >= trial
      val nextRem = ge.?((remNext - trial).asBits.bits(27, 0).asUInt, remNext)
      val nextRoot = (iterRoot.asBits.bits(24, 0) ## ge.asBits).asUInt
      iterRem := nextRem
      iterRoot := nextRoot
      iterRad := (iterRad.asBits.bits(47, 0) ## 0.B(2)).asUInt
      when(mulStep === 1.U(5)) {
        val stk = nextRem =/= 0.U(28)
        packSig26 := (nextRoot.asBits.bits(24, 0) ## stk.asBits).asUInt
        state := stRoundPack
      }.otherwise {
        mulStep := (mulStep - 1.U(5)).asBits.bits(4, 0).asUInt
      }
    }

    // Shared Subnormal Shift + Round + Post-Normalize + Pack + Flags (RISC-V tininess AFTER rounding!)
    when(state === stRoundPack) {
      val isTinyBefore = packExp < (-126).S(11)
      val subShift = ((-126).S(11) - packExp).asBits.bits(10, 0).asUInt
      val subShiftClamped = (subShift >= 26.U(11)).?(26.U(5), subShift.asBits.bits(4, 0).asUInt)
      val (subShifted, subLost) = shiftRightSticky(packSig26, 26, subShiftClamped, 5)
      val adjSig26 = isTinyBefore.?((subShifted.asBits | (0.B(25) ## subLost.asBits)).asUInt, packSig26)
      val biasedExp = isTinyBefore.?(0.S(11), (packExp + 127.S(11)).asBits.bits(10, 0).asSInt)

      val mant24 = adjSig26.asBits.bits(25, 2).asUInt
      val rBit = adjSig26.asBits.bit(1)
      val sBit = adjSig26.asBits.bit(0)
      val inx = rBit | sBit
      val inc = roundIncrement(packSign, mant24.asBits.bit(0), rBit, sBit, rmReg)
      val mantR25 = ((0.B(1) ## mant24.asBits).asUInt + inc.?(1.U(25), 0.U(25))).asBits.bits(24, 0).asUInt

      when(isTinyBefore) {
        // IEEE-754 tininess after rounding: unbounded-exponent 24-bit result < 2^-126.
        val unboundedInc = roundIncrement(packSign, packSig26.asBits.bit(2), packSig26.asBits.bit(1), packSig26.asBits.bit(0), rmReg)
        val unboundedNotTiny = (packExp === (-127).S(11)) & (packSig26.asBits.bits(25, 2) === 0xffffff.B(24)) & unboundedInc
        val promoted = mantR25.asBits.bit(23)
        val expOut = promoted.?(1.B(8), 0.B(8))
        val fracOut = promoted.?(0.B(23), mantR25.asBits.bits(22, 0))
        val uf = !unboundedNotTiny & inx
        outData := (packSign.asBits ## expOut ## fracOut).asUInt
        outFlags := (0.B(3) ## uf.asBits ## inx.asBits).asUInt
      }.otherwise {
        val carry = mantR25.asBits.bit(24)
        val finalExp = (biasedExp + carry.?(1.S(11), 0.S(11))).asBits.bits(10, 0).asSInt
        val overflow = finalExp >= 255.S(11)
        val toInf = (rmReg === 0.U(3)) | (rmReg === 4.U(3)) |
          ((rmReg === 3.U(3)) & !packSign) | ((rmReg === 2.U(3)) & packSign)
        val ovfVal = toInf.?((packSign.asBits ## 0xff.B(8) ## 0.B(23)).asUInt,
          (packSign.asBits ## 0xfe.B(8) ## 0x7fffff.B(23)).asUInt)
        val normFrac = carry.?(mantR25.asBits.bits(23, 1), mantR25.asBits.bits(22, 0))
        val normVal = (packSign.asBits ## finalExp.asBits.bits(7, 0) ## normFrac).asUInt
        outData := overflow.?(ovfVal, normVal)
        outFlags := overflow.?(0x05.U(5), inx.?(0x01.U(5), 0.U(5))) // OF|NX or NX
      }
      state := stDone
    }

    when((io.response.valid & io.response.ready) | io.cancel) {
      state := stIdle
    }

    DitDahE2Formal.assume(p.enableFormalLayers) {
      DitDahE2Formal.assumeActive(!io.request.valid | (io.request.bits.op <= 23.U(5)), "fpu_req_op_legal")
      DitDahE2Formal.assumeActive(!io.request.valid | (io.request.bits.rm <= 4.U(3)), "fpu_req_rm_legal")
    }
    DitDahE2Formal.safety(p.enableFormalLayers) {
      DitDahE2Formal.assertActive(state <= stDone, "fpu_state_legal")
      DitDahE2Formal.assertAfterReset(io.request.ready & !io.response.valid, "fpu_reset_idle")
      DitDahE2Formal.assertActive(!(io.request.ready & io.response.valid), "fpu_ready_valid_exclusive")
      val prevCancel = RegInit(false.B)
      val prevRespFire = RegInit(false.B)
      prevCancel := io.cancel
      prevRespFire := io.response.valid & io.response.ready
      DitDahE2Formal.assertActive(!prevCancel | (io.request.ready & !io.response.valid), "fpu_cancel_clears_state")
      DitDahE2Formal.assertActive(!prevRespFire | (io.request.ready & !io.response.valid), "fpu_resp_fire_returns_idle")
      val respHeld = RegInit(false.B)
      val heldData = Reg(UInt(32))
      val heldFlags = Reg(UInt(5))
      respHeld := io.response.valid & !io.response.ready & !io.cancel
      when(io.response.valid & !io.response.ready & !io.cancel) {
        heldData := io.response.bits.data
        heldFlags := io.response.bits.flags
      }
      DitDahE2Formal.assertActive(
        !respHeld | (io.response.valid & (io.response.bits.data === heldData) & (io.response.bits.flags === heldFlags)),
        "fpu_resp_stable_unless_cancel"
      )
      val prevExactNoFlag = RegInit(false.B)
      val prevCmpMinMax = RegInit(false.B)
      prevExactNoFlag := io.request.valid & io.request.ready & !io.cancel &
        (isFsgnj | isFsgnjn | isFsgnjx | isFclass | isFmvxw | isFmvwx)
      prevCmpMinMax := io.request.valid & io.request.ready & !io.cancel &
        (isFmin | isFmax | isFeq | isFlt | isFle)
      DitDahE2Formal.assertActive(
        !prevExactNoFlag | (io.response.valid & (io.response.bits.flags === 0.U(5))),
        "fpu_exact_ops_zero_flags"
      )
      DitDahE2Formal.assertActive(
        !prevCmpMinMax | (io.response.valid & (io.response.bits.flags.asBits.bits(3, 0) === 0.B(4))),
        "fpu_cmp_minmax_only_nv_flag"
      )
    }
    DitDahE2Formal.cover(p.enableFormalLayers) {
      DitDahE2Formal.coverActive(io.request.valid & io.request.ready, "fpu_req_fire")
      DitDahE2Formal.coverActive(io.response.valid & io.response.ready, "fpu_resp_fire")
      DitDahE2Formal.coverActive(io.cancel & !io.request.ready, "fpu_cancel_busy")
      DitDahE2Formal.coverActive(io.cancel & io.response.valid, "fpu_cancel_done")
      DitDahE2Formal.coverActive(io.response.valid & (io.response.bits.flags =/= 0.U(5)), "fpu_nonzero_flags")
    }

class FpuUnitIO(p: Parameters) extends HWBundle(p):
  val clock = Flipped(Clock())
  val reset = Flipped(Reset())
  val cancel = Flipped(Bool())
  val decoded = Flipped(UInt(32))
  val intRs1Data = Flipped(UInt(32))
  val fpEnabled = Flipped(Bool())
  val frm = Flipped(UInt(3))
  val canStart = Flipped(Bool())
  val advance = Flipped(Bool())
  val mValid = Flipped(Bool())
  val mTrap = Flipped(Bool())
  val mRd = Flipped(UInt(5))
  val mFpWrites = Flipped(Bool())
  val mFpLoad = Flipped(Bool())
  val mValue = Flipped(UInt(32))
  val loadValue = Flipped(UInt(32))
  val returnedLoad = Flipped(Bool())
  val commitWrite = Flipped(Bool())
  val isFlw = Aligned(Bool())
  val isFsw = Aligned(Bool())
  val isFpuExec = Aligned(Bool())
  val fpLegal = Aligned(Bool())
  val fpWritesRd = Aligned(Bool())
  val fpWritesIntRd = Aligned(Bool())
  val fpUsesIntRs1 = Aligned(Bool())
  val fpLoadUse = Aligned(Bool())
  val fpStoreData = Aligned(UInt(32))
  val fpuReady = Aligned(Bool())
  val fpuValue = Aligned(UInt(32))
  val fpuFlags = Aligned(UInt(5))

@generator
object FpuUnit extends Generator[Parameters, UnitLayers, FpuUnitIO, UnitProbe]:
  override def moduleName(p: Parameters): String = "DitDahE2FpuUnit"
  def architecture(p: Parameters) =
    val io = summon[Interface[FpuUnitIO]]
    given ClockScope = ClockScope.posedge(io.clock)
    given ResetScope = ResetScope.syncActiveHigh(io.reset)

    val fpRegs = Seq.fill(32)(RegInit(0.U(32)))
    val commitData = io.mFpLoad.?(io.loadValue, io.mValue)
    for i <- 0 until 32 do
      when(io.commitWrite & (io.mRd === i.U(5))) { fpRegs(i) := commitData }

    val bits = io.decoded.asBits
    val opcode = bits.bits(6, 0)
    val funct3 = bits.bits(14, 12)
    val rs1 = bits.bits(19, 15).asUInt
    val rs2 = bits.bits(24, 20).asUInt
    val rs3 = bits.bits(31, 27).asUInt
    val fmt = bits.bits(26, 25)
    val funct7 = bits.bits(31, 25)

    val isFlw = (opcode === 0x07.B(7)) & (funct3 === 2.B(3))
    val isFsw = (opcode === 0x27.B(7)) & (funct3 === 2.B(3))
    val isFmadd  = (opcode === 0x43.B(7)) & (fmt === 0.B(2))
    val isFmsub  = (opcode === 0x47.B(7)) & (fmt === 0.B(2))
    val isFnmsub = (opcode === 0x4b.B(7)) & (fmt === 0.B(2))
    val isFnmadd = (opcode === 0x4f.B(7)) & (fmt === 0.B(2))
    val isFma = isFmadd | isFmsub | isFnmsub | isFnmadd

    val isOpFp = opcode === 0x53.B(7)
    val isFadd   = isOpFp & (funct7 === 0x00.B(7))
    val isFsub   = isOpFp & (funct7 === 0x04.B(7))
    val isFmul   = isOpFp & (funct7 === 0x08.B(7))
    val isFdiv   = isOpFp & (funct7 === 0x0c.B(7))
    val isFsqrt  = isOpFp & (funct7 === 0x2c.B(7)) & (rs2 === 0.U(5))
    val isFsgnj  = isOpFp & (funct7 === 0x10.B(7)) & (funct3 === 0.B(3))
    val isFsgnjn = isOpFp & (funct7 === 0x10.B(7)) & (funct3 === 1.B(3))
    val isFsgnjx = isOpFp & (funct7 === 0x10.B(7)) & (funct3 === 2.B(3))
    val isFmin   = isOpFp & (funct7 === 0x14.B(7)) & (funct3 === 0.B(3))
    val isFmax   = isOpFp & (funct7 === 0x14.B(7)) & (funct3 === 1.B(3))
    val isFcvtws  = isOpFp & (funct7 === 0x60.B(7)) & (rs2 === 0.U(5))
    val isFcvtwus = isOpFp & (funct7 === 0x60.B(7)) & (rs2 === 1.U(5))
    val isFmvxw  = isOpFp & (funct7 === 0x70.B(7)) & (rs2 === 0.U(5)) & (funct3 === 0.B(3))
    val isFclass = isOpFp & (funct7 === 0x70.B(7)) & (rs2 === 0.U(5)) & (funct3 === 1.B(3))
    val isFle    = isOpFp & (funct7 === 0x50.B(7)) & (funct3 === 0.B(3))
    val isFlt    = isOpFp & (funct7 === 0x50.B(7)) & (funct3 === 1.B(3))
    val isFeq    = isOpFp & (funct7 === 0x50.B(7)) & (funct3 === 2.B(3))
    val isFcvtsw  = isOpFp & (funct7 === 0x68.B(7)) & (rs2 === 0.U(5))
    val isFcvtswu = isOpFp & (funct7 === 0x68.B(7)) & (rs2 === 1.U(5))
    val isFmvwx  = isOpFp & (funct7 === 0x78.B(7)) & (rs2 === 0.U(5)) & (funct3 === 0.B(3))

    val isFpuExec = isFma | isFadd | isFsub | isFmul | isFdiv | isFsqrt |
      isFsgnj | isFsgnjn | isFsgnjx | isFmin | isFmax |
      isFcvtws | isFcvtwus | isFmvxw | isFclass | isFle | isFlt | isFeq |
      isFcvtsw | isFcvtswu | isFmvwx
    val fpUsesRm = isFma | isFadd | isFsub | isFmul | isFdiv | isFsqrt |
      isFcvtws | isFcvtwus | isFcvtsw | isFcvtswu
    val effRm = (funct3 === 7.B(3)).?(io.frm, funct3.asUInt)
    val rmValid = !fpUsesRm | (effRm <= 4.U(3))

    val fpLegal = (isFlw | isFsw | isFpuExec) & io.fpEnabled & rmValid
    val fpWritesIntRd = (isFcvtws | isFcvtwus | isFmvxw | isFclass | isFle | isFlt | isFeq) & fpLegal
    val fpWritesRd = (isFlw | (isFpuExec & !fpWritesIntRd)) & fpLegal
    val fpUsesIntRs1 = (isFlw | isFsw | isFcvtsw | isFcvtswu | isFmvwx) & fpLegal

    val usesFp1 = (isFpuExec & !(isFcvtsw | isFcvtswu | isFmvwx)) & fpLegal
    val usesFp2 = (isFsw | isFma | isFadd | isFsub | isFmul | isFdiv |
      isFsgnj | isFsgnjn | isFsgnjx | isFmin | isFmax | isFle | isFlt | isFeq) & fpLegal
    val usesFp3 = isFma & fpLegal

    def readFp(idx: Referable[UInt]): Wire[UInt] =
      val v = Wire(UInt(32))
      v := fpRegs(0)
      for i <- 1 until 32 do
        when(idx === i.U(5)) { v := fpRegs(i) }
      v

    val fpProducer = io.mValid & io.mFpWrites & !io.mTrap
    val m1 = fpProducer & usesFp1 & (rs1 === io.mRd)
    val m2 = fpProducer & usesFp2 & (rs2 === io.mRd)
    val m3 = fpProducer & usesFp3 & (rs3 === io.mRd)
    val fpLoadUse = io.mFpLoad & (m1 | m2 | m3) & !io.returnedLoad
    val fwdVal = io.mFpLoad.?(io.loadValue, io.mValue)
    val fpA = m1.?(fwdVal, readFp(rs1))
    val fpB = m2.?(fwdVal, readFp(rs2))
    val fpC = m3.?(fwdVal, readFp(rs3))

    val fpuOp = Wire(UInt(5))
    fpuOp := FpuOp.FADD.U(5)
    when(isFsub)    { fpuOp := FpuOp.FSUB.U(5) }
    when(isFmul)    { fpuOp := FpuOp.FMUL.U(5) }
    when(isFdiv)    { fpuOp := FpuOp.FDIV.U(5) }
    when(isFsqrt)   { fpuOp := FpuOp.FSQRT.U(5) }
    when(isFmadd)   { fpuOp := FpuOp.FMADD.U(5) }
    when(isFmsub)   { fpuOp := FpuOp.FMSUB.U(5) }
    when(isFnmsub)  { fpuOp := FpuOp.FNMSUB.U(5) }
    when(isFnmadd)  { fpuOp := FpuOp.FNMADD.U(5) }
    when(isFsgnj)   { fpuOp := FpuOp.FSGNJ.U(5) }
    when(isFsgnjn)  { fpuOp := FpuOp.FSGNJN.U(5) }
    when(isFsgnjx)  { fpuOp := FpuOp.FSGNJX.U(5) }
    when(isFmin)    { fpuOp := FpuOp.FMIN.U(5) }
    when(isFmax)    { fpuOp := FpuOp.FMAX.U(5) }
    when(isFeq)     { fpuOp := FpuOp.FEQ.U(5) }
    when(isFlt)     { fpuOp := FpuOp.FLT.U(5) }
    when(isFle)     { fpuOp := FpuOp.FLE.U(5) }
    when(isFclass)  { fpuOp := FpuOp.FCLASS.U(5) }
    when(isFmvxw)   { fpuOp := FpuOp.FMVXW.U(5) }
    when(isFmvwx)   { fpuOp := FpuOp.FMVWX.U(5) }
    when(isFcvtws)  { fpuOp := FpuOp.FCVTWS.U(5) }
    when(isFcvtwus) { fpuOp := FpuOp.FCVTWUS.U(5) }
    when(isFcvtsw)  { fpuOp := FpuOp.FCVTSW.U(5) }
    when(isFcvtswu) { fpuOp := FpuOp.FCVTSWU.U(5) }

    val fpu = Fpu.instantiate(p)
    val fpuPending = RegInit(false.B)
    fpu.io.clock := io.clock
    fpu.io.reset := io.reset
    fpu.io.cancel := io.cancel
    val startReq = io.canStart & isFpuExec & fpLegal & !fpuPending & !fpLoadUse
    fpu.io.request.valid := startReq
    fpu.io.request.bits.op := fpuOp
    fpu.io.request.bits.rm := effRm
    fpu.io.request.bits.a := startReq.?((isFcvtsw | isFcvtswu | isFmvwx).?(io.intRs1Data, fpA), 0.U(32))
    fpu.io.request.bits.b := startReq.?(fpB, 0.U(32))
    fpu.io.request.bits.c := startReq.?(fpC, 0.U(32))
    fpu.io.response.ready := io.advance & isFpuExec & fpLegal
    val started = fpu.io.request.valid & fpu.io.request.ready
    val finished = fpu.io.response.valid & fpu.io.response.ready
    when(started) { fpuPending := true.B }
    when(finished | io.cancel) { fpuPending := false.B }

    io.isFlw := isFlw & fpLegal
    io.isFsw := isFsw & fpLegal
    io.isFpuExec := isFpuExec & fpLegal
    io.fpLegal := fpLegal
    io.fpWritesRd := fpWritesRd
    io.fpWritesIntRd := fpWritesIntRd
    io.fpUsesIntRs1 := fpUsesIntRs1
    io.fpLoadUse := fpLoadUse
    io.fpStoreData := fpB
    io.fpuReady := fpuPending & fpu.io.response.valid
    io.fpuValue := fpu.io.response.bits.data
    io.fpuFlags := fpu.io.response.bits.flags

    DitDahE2Formal.safety(p.enableFormalLayers) {
      // mstatus.FS == 0 (!fpEnabled) completely gates decode, writeback, and FPU dispatch.
      DitDahE2Formal.assertActive(
        io.fpEnabled | (!io.fpLegal & !io.isFlw & !io.isFsw & !io.isFpuExec &
          !io.fpWritesRd & !io.fpWritesIntRd & !io.fpUsesIntRs1 &
          !fpu.io.request.valid & !fpu.io.response.ready),
        "fpu_unit_fs_off_gated"
      )
      DitDahE2Formal.assertActive(!(fpUsesRm & (effRm > 4.U(3))) | !io.fpLegal, "fpu_unit_illegal_rm_rejected")
      DitDahE2Formal.assertAfterReset(!fpuPending & !io.fpuReady, "fpu_unit_reset_idle")
      val prevCancel = RegInit(false.B)
      val prevFinished = RegInit(false.B)
      prevCancel := io.cancel
      prevFinished := finished
      DitDahE2Formal.assertActive(!prevCancel | (!fpuPending & !io.fpuReady), "fpu_unit_cancel_no_stale_ready")
      DitDahE2Formal.assertActive(!prevFinished | (!fpuPending & !io.fpuReady), "fpu_unit_finish_clears_pending")
      DitDahE2Formal.assertActive(fpuPending === !fpu.io.request.ready, "fpu_unit_pending_lockstep")
      DitDahE2Formal.assertActive(!(fpuPending & fpu.io.request.valid), "fpu_unit_no_overlap_start")
      DitDahE2Formal.assertActive(!io.fpuReady | (fpuPending & fpu.io.response.valid), "fpu_unit_ready_requires_pending_valid")
      DitDahE2Formal.assertActive(
        !fpu.io.request.valid | (io.fpEnabled & io.fpLegal & !io.fpLoadUse),
        "fpu_unit_start_requires_legal_no_hazard"
      )
      DitDahE2Formal.assertActive(
        !fpu.io.request.valid | (fpu.io.request.bits.op <= 23.U(5)),
        "fpu_unit_dispatches_legal_op"
      )
      DitDahE2Formal.assertActive(
        !fpu.io.request.valid | (fpu.io.request.bits.rm <= 4.U(3)),
        "fpu_unit_dispatches_legal_rm"
      )
    }
    DitDahE2Formal.cover(p.enableFormalLayers) {
      DitDahE2Formal.coverActive(!io.fpEnabled & (isFlw | isFsw | isFpuExec), "fpu_unit_fs_off_blocks_fp")
      DitDahE2Formal.coverActive(started, "fpu_unit_exec_start")
      DitDahE2Formal.coverActive(finished, "fpu_unit_exec_finish")
      DitDahE2Formal.coverActive(io.cancel & fpuPending, "fpu_unit_cancel_pending")
      DitDahE2Formal.coverActive(io.fpLoadUse, "fpu_unit_fp_load_use")
    }
