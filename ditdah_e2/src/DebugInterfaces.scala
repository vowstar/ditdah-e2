// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import me.jiuyang.stdlib.*
import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*

class DebugAbstractCommand extends Bundle:
  val memory = Aligned(Bool())
  val write = Aligned(Bool())
  val size = Aligned(UInt(2))
  val register = Aligned(UInt(16))
  val transfer = Aligned(Bool())
  val postIncrement = Aligned(Bool())
  val postExec = Aligned(Bool())

class DebugHartOperands extends Bundle:
  val address = Aligned(UInt(32))
  val data = Aligned(UInt(32))

class DebugHartRequest extends Bundle:
  val memory = Aligned(Bool())
  val write = Aligned(Bool())
  val size = Aligned(UInt(2))
  val register = Aligned(UInt(16))
  val address = Aligned(UInt(32))
  val data = Aligned(UInt(32))
  val transfer = Aligned(Bool())
  val postExec = Aligned(Bool())
  val program0 = Aligned(UInt(32))
  val program1 = Aligned(UInt(32))

class DebugHartResponse extends Bundle:
  val data = Aligned(UInt(32))
  val error = Aligned(UInt(3))
  val dataValid = Aligned(Bool())

class DebugHartControl extends Bundle:
  val active = Aligned(Bool())
  val halt = Aligned(Bool())
  val resume = Aligned(Bool())
  val reset = Aligned(Bool())
  val haltOnReset = Aligned(Bool())

class DebugHartStatus extends Bundle:
  val halted = Aligned(Bool())
  val running = Aligned(Bool())
  val unavailable = Aligned(Bool())
  val resetEvent = Aligned(Bool())
  val resumeAck = Aligned(Bool())
  val resetPending = Aligned(Bool())

class DebugHartPort extends Bundle:
  val request = Aligned(Decoupled(new DebugHartRequest))
  val response = Flipped(Decoupled(new DebugHartResponse))
  val control = Aligned(new DebugHartControl)
  val status = Flipped(new DebugHartStatus)

class DebugModuleIO(p: Parameters) extends HWBundle(p):
  val clock = Flipped(Clock())
  val reset = Flipped(Reset())
  val dmi = Flipped(new DmiPort)
  val hart = Aligned(new DebugHartPort)
  val systemBus = Option.when(p.enableSba)(Aligned(new MemoryPort))

class DebugSystemBusIO(p: Parameters) extends HWBundle(p):
  val clock = Flipped(Clock())
  val reset = Flipped(Reset())
  val active = Flipped(Bool())
  val accepted = Flipped(Bool())
  val request = Flipped(new DmiRequest)
  val readData = Aligned(UInt(32))
  val idle = Aligned(Bool())
  val systemBus = Aligned(new MemoryPort)
