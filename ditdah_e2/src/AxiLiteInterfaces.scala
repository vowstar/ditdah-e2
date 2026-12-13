// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import com.vowstar.ditdah.protocol.{Axi4LiteBundle, ClockBundle, ResetBundle}
import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.valuetpe.*

class AxiLiteIO(p: Parameters) extends HWBundle(p):
  val clock: BundleField[ClockBundle] = Flipped(new ClockBundle)
  val reset: BundleField[ResetBundle] = Flipped(new ResetBundle)
  val instruction: BundleField[MemoryPort] = Flipped(new MemoryPort)
  val data: BundleField[MemoryPort] = Flipped(new MemoryPort)
  val axi: BundleField[Axi4LiteBundle] = Aligned(new Axi4LiteBundle(32, 32))
