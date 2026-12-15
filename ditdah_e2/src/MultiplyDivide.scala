// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import me.jiuyang.stdlib.*
import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*

class MultiplyDivideRequest extends Bundle:
  val operation = Aligned(UInt(3))
  val left = Aligned(UInt(32))
  val right = Aligned(UInt(32))

class MultiplyDivideIO(p: Parameters) extends HWBundle(p):
  val clock = Flipped(Clock())
  val reset = Flipped(Reset())
  val cancel = Flipped(Bool())
  val request = Flipped(Decoupled(new MultiplyDivideRequest))
  val response = Aligned(Decoupled(UInt(32)))

@generator
object MultiplyDivide extends Generator[Parameters, UnitLayers, MultiplyDivideIO, UnitProbe]:
  override def moduleName(p: Parameters): String = "DitDahE2MultiplyDivide"
  def architecture(p: Parameters) =
    val io = summon[Interface[MultiplyDivideIO]]
    given ClockScope = ClockScope.posedge(io.clock)
    given ResetScope = ResetScope.syncActiveHigh(io.reset)
    val active = RegInit(false.B)
    val valid = RegInit(false.B)
    val value = Reg(UInt(32))
    val operation = Reg(UInt(3))
    val iteration = Reg(UInt(6))
    val negative = Reg(Bool())
    val remainderNegative = Reg(Bool())
    val zeroDivisor = Reg(Bool())
    val product = Reg(UInt(64))
    val multiplicand = Reg(UInt(32))
    val multiplier = Reg(UInt(32))
    val divisor = multiplicand
    val quotient = multiplier
    val remainder = product.asBits.bits(32, 0).asUInt

    io.request.ready := !active & !valid & !io.cancel
    io.response.valid := valid & !io.cancel
    io.response.bits := value
    when(io.response.valid & io.response.ready) { valid := false.B }

    val startFire = io.request.valid & io.request.ready
    val requested = io.request.bits.operation
    val leftSigned = (requested === 1.U(3)) | (requested === 2.U(3)) |
      (requested === 4.U(3)) | (requested === 6.U(3))
    val rightSigned = (requested === 1.U(3)) | (requested === 4.U(3)) | (requested === 6.U(3))
    val leftNegative = leftSigned & io.request.bits.left.asBits.bit(31)
    val rightNegative = rightSigned & io.request.bits.right.asBits.bit(31)
    val leftMagnitude = leftNegative.?(
      (0.U(32) - io.request.bits.left).asBits.bits(31, 0).asUInt, io.request.bits.left)
    val rightMagnitude = rightNegative.?(
      (0.U(32) - io.request.bits.right).asBits.bits(31, 0).asUInt, io.request.bits.right)
    val narrowMultiply = (requested === 0.U(3)) &
      (io.request.bits.left.asBits.bits(31, 9) === 0.B(23)) &
      (io.request.bits.right.asBits.bits(31, 9) === 0.B(23))
    val smallProduct = io.request.bits.left.asBits.bits(8, 0).asUInt *
      io.request.bits.right.asBits.bits(8, 0).asUInt

    when(startFire) {
      active := true.B
      operation := requested
      iteration := 0.U(6)
      negative := leftNegative ^ rightNegative
      remainderNegative := leftNegative
      zeroDivisor := io.request.bits.right === 0.U(32)
      product := 0.U(64)
      multiplicand := rightMagnitude
      multiplier := leftMagnitude
      when(requested.asBits.bit(2) & (io.request.bits.right === 0.U(32))) {
        value := io.request.bits.left
      }
      when(narrowMultiply) {
        active := false.B
        valid := true.B
        value := (0.B(14) ## smallProduct.asBits).asUInt
      }
    }

    // Right-shifting product accumulates a narrow partial product with one 36-bit adder.
    val multiplyBitsPerCycle = p.multiplyBitsPerCycle
    val ppW = 32 + multiplyBitsPerCycle
    val partialProduct =
      if multiplyBitsPerCycle == 1 then
        multiplier.asBits.bit(0).?((0.B(1) ## multiplicand.asBits).asUInt, 0.U(33))
      else
        (multiplicand * multiplier.asBits.bits(multiplyBitsPerCycle - 1, 0).asUInt).asBits.bits(ppW - 1, 0).asUInt
    val sumHigh = ((0.B(multiplyBitsPerCycle) ## product.asBits.bits(63, 32)).asUInt + partialProduct).asBits.bits(ppW - 1, 0)
    val shiftedProduct = (sumHigh ## product.asBits.bits(31, multiplyBitsPerCycle)).asUInt
    val stepShift = if multiplyBitsPerCycle == 4 then 2 else if multiplyBitsPerCycle == 2 then 1 else 0
    val stepCount = 32 / multiplyBitsPerCycle
    val stepBits = 5 - stepShift
    val step = iteration.asBits.bits(4, stepShift)
    val earlyMulLow = Wire(UInt(32))
    earlyMulLow := shiftedProduct.asBits.bits(31, 0).asUInt
    for k <- 0 until stepCount - 1 do
      val sr = 32 - multiplyBitsPerCycle * (k + 1)
      when(step === k.B(stepBits)) {
        earlyMulLow := shiftedProduct.asBits.bits(31 + sr, sr).asUInt
      }
    val alignedLow = Wire(UInt(32))
    val alignedHigh = Wire(UInt(32))
    alignedLow := product.asBits.bits(31, 0).asUInt
    alignedHigh := product.asBits.bits(63, 32).asUInt
    when(!iteration.asBits.bit(5)) {
      alignedLow := 0.U(32)
      alignedHigh := 0.U(32)
      for k <- 1 until stepCount do
        val sr = 32 - multiplyBitsPerCycle * k
        val hiBits = multiplyBitsPerCycle * k
        when(step === k.B(stepBits)) {
          alignedLow := product.asBits.bits(31 + sr, sr).asUInt
          alignedHigh := (0.B(sr) ## product.asBits.bits(63, 64 - hiBits)).asUInt
        }
    }

    val shifted = (remainder.asBits.bits(31, 0) ## quotient.asBits.bits(31, 31)).asUInt
    val extendedDivisor = (0.B(1) ## divisor.asBits).asUInt
    val divDiff = ((0.B(1) ## shifted.asBits).asUInt - (0.B(1) ## extendedDivisor.asBits).asUInt).asBits
    val subtract = !divDiff.bit(33)
    // Share one 32-bit final negator across MULH (-product[63:32]) and DIV/REM.
    val remainderLow = remainder.asBits.bits(31, 0).asUInt
    val divValue = operation.asBits.bit(1).?(remainderLow, quotient)
    val divNegate = operation.asBits.bit(1).?(remainderNegative, negative)
    val negSource = operation.asBits.bit(2).?(divValue, alignedHigh)
    val negCarry = operation.asBits.bit(2) | (alignedLow === 0.U(32))
    val negated32 = ((~negSource.asBits).asUInt + negCarry.?(1.U(32), 0.U(32))).asBits.bits(31, 0).asUInt
    val correctedProductHigh = negative.?(negated32, alignedHigh)
    val correctedDiv = divNegate.?(negated32, divValue)

    when(active) {
      val multiplyComplete = !operation.asBits.bit(2) & (multiplier === 0.U(32))
      when((iteration =/= 32.U(6)) & !multiplyComplete) {
        val advance = operation.asBits.bit(2).?(1.U(6), multiplyBitsPerCycle.U(6))
        iteration := (iteration + advance).asBits.bits(5, 0).asUInt
        when(operation.asBits.bit(2)) {
          val nextRemainder = subtract.?(divDiff.bits(32, 0).asUInt, shifted)
          product := (0.B(31) ## nextRemainder.asBits).asUInt
          multiplier := (quotient.asBits.bits(30, 0) ## subtract.asBits).asUInt
        }.otherwise {
          product := shiftedProduct
          multiplier := (0.B(multiplyBitsPerCycle) ## multiplier.asBits.bits(31, multiplyBitsPerCycle)).asUInt
          when((operation === 0.U(3)) &
            (multiplier.asBits.bits(31, multiplyBitsPerCycle).asUInt === 0.U(32 - multiplyBitsPerCycle))) {
            active := false.B
            valid := true.B
            value := earlyMulLow
          }
        }
      }.otherwise {
        active := false.B
        valid := true.B
        value := (operation === 0.U(3)).?(alignedLow, correctedProductHigh)
        when(operation.asBits.bit(2)) {
          value := zeroDivisor.?(
            operation.asBits.bit(1).?(value, 0xffffffffL.U(32)),
            correctedDiv)
        }
      }
    }
    when(io.cancel) {
      active := false.B
      valid := false.B
    }
