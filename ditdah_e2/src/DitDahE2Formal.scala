// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import java.lang.foreign.Arena
import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.ltltpe.*
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*
import org.llvm.mlir.scalalib.capi.ir.{Block, Context}

/** Dual-engine formal SVA helpers emitted into the top-level Formal layer. */
object DitDahE2Formal:
  def safety(enabled: Boolean)(
    body: (Arena, Context, Block, LayerTree, Seq[LayerTree], sourcecode.File, sourcecode.Line) ?=> Unit
  )(using Arena, Context, Block, Seq[LayerTree], sourcecode.File, sourcecode.Line): Unit =
    if enabled then
      layer("Formal"):
        layer("Safety"):
          body

  def assume(enabled: Boolean)(
    body: (Arena, Context, Block, LayerTree, Seq[LayerTree], sourcecode.File, sourcecode.Line) ?=> Unit
  )(using Arena, Context, Block, Seq[LayerTree], sourcecode.File, sourcecode.Line): Unit =
    if enabled then
      layer("Formal"):
        layer("Assume"):
          body

  def liveness(enabled: Boolean)(
    body: (Arena, Context, Block, LayerTree, Seq[LayerTree], sourcecode.File, sourcecode.Line) ?=> Unit
  )(using Arena, Context, Block, Seq[LayerTree], sourcecode.File, sourcecode.Line): Unit =
    if enabled then
      layer("Formal"):
        layer("Liveness"):
          body

  def cover(enabled: Boolean)(
    body: (Arena, Context, Block, LayerTree, Seq[LayerTree], sourcecode.File, sourcecode.Line) ?=> Unit
  )(using Arena, Context, Block, Seq[LayerTree], sourcecode.File, sourcecode.Line): Unit =
    if enabled then
      layer("Formal"):
        layer("Cover"):
          body

  def assertActive(pred: Referable[Bool], label: String)(using
    Arena, Context, Block, InstanceContext, ClockScope, ResetScope,
    sourcecode.File, sourcecode.Line, sourcecode.Name.Machine
  ): Unit =
    given ClockEvent = posedge(summon[ClockScope].clock)
    Assert((summon[ResetScope].reset.asBool | pred).S, label)

  def assertAfterReset(pred: Referable[Bool], label: String)(using
    Arena, Context, Block, InstanceContext, ClockScope, ResetScope,
    sourcecode.File, sourcecode.Line, sourcecode.Name.Machine
  ): Unit =
    val afterReset = RegInit(true.B)
    afterReset := false.B
    assertActive(!afterReset | pred, label)

  def assumeActive(pred: Referable[Bool], label: String)(using
    Arena, Context, Block, InstanceContext, ClockScope, ResetScope,
    sourcecode.File, sourcecode.Line, sourcecode.Name.Machine
  ): Unit =
    given ClockEvent = posedge(summon[ClockScope].clock)
    Assume((summon[ResetScope].reset.asBool | pred).S, label)

  def coverActive(pred: Referable[Bool], label: String)(using
    Arena, Context, Block, InstanceContext, ClockScope, ResetScope,
    sourcecode.File, sourcecode.Line, sourcecode.Name.Machine
  ): Unit =
    given ClockEvent = posedge(summon[ClockScope].clock)
    Cover((!summon[ResetScope].reset.asBool & pred).S, label)

  def assertEventually(trigger: Referable[Bool], response: Referable[Bool], label: String)(using
    Arena, Context, Block, InstanceContext, ClockScope, ResetScope,
    sourcecode.File, sourcecode.Line, sourcecode.Name.Machine
  ): Unit =
    given ClockEvent = posedge(summon[ClockScope].clock)
    val rst = summon[ResetScope].reset.asBool
    Assert(always((!rst & trigger).S |-> eventually((rst | response).S)), label)

  def assertDecoupledStable(
    valid: Referable[Bool],
    ready: Referable[Bool],
    payload: Referable[Bits],
    width: Int,
    label: String
  )(using
    Arena, Context, Block, InstanceContext, ClockScope, ResetScope,
    sourcecode.File, sourcecode.Line, sourcecode.Name.Machine
  ): Unit =
    val stalled = RegInit(false.B)
    val heldPayload = Reg(Bits(width))
    stalled := valid & !ready
    when(valid & !ready) { heldPayload := payload }
    assertActive(!stalled | (valid & (payload === heldPayload)), label)

  def assumeDecoupledStable(
    valid: Referable[Bool],
    ready: Referable[Bool],
    payload: Referable[Bits],
    width: Int,
    label: String
  )(using
    Arena, Context, Block, InstanceContext, ClockScope, ResetScope,
    sourcecode.File, sourcecode.Line, sourcecode.Name.Machine
  ): Unit =
    val stalled = RegInit(false.B)
    val heldPayload = Reg(Bits(width))
    stalled := valid & !ready
    when(valid & !ready) { heldPayload := payload }
    assumeActive(!stalled | (valid & (payload === heldPayload)), label)
