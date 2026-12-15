// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import me.jiuyang.zaozi.Parameter

@upickle.implicits.serializeDefaults(true)
case class Parameters(resetVector: Long = 0, enableM: Boolean = true, enableC: Boolean = true,
                      protectedMode: Boolean = false, enableDebug: Boolean = false, enableA: Boolean = false,
                      enableZba: Boolean = false, enableZbb: Boolean = false, enableZbs: Boolean = false,
                      enableJtag: Boolean = false, jtagIdcode: Option[Long] = None,
                      triggerCount: Int = 0, enableSba: Boolean = false,
                      multiplyBitsPerCycle: Int = 4, axiConcurrent: Boolean = true,
                      branchPrediction: Boolean = true, enableFormalLayers: Boolean = false,
                      enableTcm: Boolean = false,
                      itcmBase: Long = 0x00010000L, itcmSize: Long = 0x00004000L,
                      dtcmBase: Long = 0x20010000L, dtcmSize: Long = 0x00008000L,
                      enableFpu: Boolean = false, iCacheBytes: Int = 0,
                      enableTrace: Boolean = true, enableDft: Boolean = false,
                      enableWarmReset: Boolean = false, enableBootStraps: Boolean = false,
                      enableNmi: Boolean = false, enableAlwaysOnClock: Boolean = false,
                      enableCoreStatus: Boolean = false) extends Parameter:
  require(resetVector >= 0 && resetVector <= 0xffffffffL, "resetVector must fit RV32")
  require((resetVector & (if enableC then 1 else 3)) == 0, "resetVector must satisfy instruction alignment")
  require(Set(1, 2, 4).contains(multiplyBitsPerCycle), "multiplyBitsPerCycle must be one, two or four")
  require(triggerCount == 0 || triggerCount == 2, "triggerCount must be zero or two")
  require(triggerCount == 0 || enableDebug, "Execute triggers require Debug")
  require(!enableSba || enableDebug, "System bus access requires Debug")
  require(!enableJtag || enableDebug, "JTAG transport requires Debug")
  require(jtagIdcode.forall(id => id > 0 && id <= 0xffffffffL && (id & 1) == 1),
    "JTAG IDCODE must be an odd unsigned 32-bit value")
  require(!enableJtag || enableBootStraps || jtagIdcode.nonEmpty, "JTAG transport requires an explicit IDCODE")
  require(Set(0, 4096, 8192).contains(iCacheBytes), "iCacheBytes must be 0, 4096, or 8192")
  if enableTcm then
    val tcmAlignMask = if iCacheBytes > 0 then 15L else 3L
    require(itcmSize >= 0 && dtcmSize >= 0 && (itcmSize > 0 || dtcmSize > 0),
      "TCM requires at least one non-empty ITCM or DTCM bank")
    if itcmSize > 0 then
      require(itcmBase >= 0 && itcmBase <= 0xffffffffL && (itcmBase & tcmAlignMask) == 0 && (itcmSize & tcmAlignMask) == 0 &&
        itcmBase + itcmSize <= 0x100000000L, "ITCM region must satisfy alignment and fit RV32")
    if dtcmSize > 0 then
      require(dtcmBase >= 0 && dtcmBase <= 0xffffffffL && (dtcmBase & tcmAlignMask) == 0 && (dtcmSize & tcmAlignMask) == 0 &&
        dtcmBase + dtcmSize <= 0x100000000L, "DTCM region must satisfy alignment and fit RV32")
    if itcmSize > 0 && dtcmSize > 0 then
      require(itcmBase + itcmSize <= dtcmBase || dtcmBase + dtcmSize <= itcmBase,
        "ITCM and DTCM regions must not overlap")

given upickle.default.ReadWriter[Parameters] = upickle.default.macroRW
