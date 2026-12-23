/* SPDX-License-Identifier: GPL-2.0 */
/*
 * padavan-tw：MT7621 自動超頻（tw-oc）對核心其他部分的介面。
 * 實作在 arch/mips/ralink/tw-oc.c（CONFIG_MT7621_OC），說明見 docs/AUTO-OC.md。
 */
#ifndef _LINUX_TW_OC_H
#define _LINUX_TW_OC_H

#include <linux/types.h>

#ifdef CONFIG_MT7621_OC
/*
 * 這次開機是不是「校準中、而且跑在還沒證明算得對的頻率」：是的話 MTD 的抹除與寫入一律回 -EROFS
 * （drivers/mtd/mtdcore.c 由 tools/kernel-510/mt7621-oc.py 掛上），校準期間保證完全不寫 Flash。
 */
bool tw_oc_flash_locked(void);
/* ralink_clk_init 讀到 CPU PLL 之後呼叫，回傳要用的 PLL 值（已經寫進硬體） */
u32 tw_oc_clk_init(u32 pll, u32 xtal_clk);
#else
static inline bool tw_oc_flash_locked(void) { return false; }
#endif

#endif
