// SPDX-License-Identifier: GPL-2.0
/*
 * padavan-tw：MT7621 自動超頻（tw-oc）的核心部分。設計說明見 docs/AUTO-OC.md。
 *
 * 由 tools/kernel-510/mt7621-oc.py 放進 arch/mips/ralink/，CONFIG_MT7621_OC 時編譯。
 *
 * 1. 開機很早（ralink_clk_init 讀到 CPU PLL 之後，只有 CPU0、中斷關閉）呼叫 tw_oc_clk_init()：
 *    - 讀「保留記憶體頁」（一頁 4 KB，位址由 dts 的 tw_oc_addr= 給，同時用 memmap=4K$<位址> 保留起來）；
 *      簽章、版本、大小、CRC 都對才算有效。斷電後記憶體內容是亂的，認不出來 → 當成冷開機。
 *    - 依保留頁的狀態決定這次用「基準頻率」（CONFIG_MT7621_CPU_FREQ，預設 1000 MHz）還是「目標頻率」：
 *        ARMED／RUNNING／GOOD 且嘗試次數未滿 → 嘗試次數 +1、狀態改 RUNNING、套用目標頻率
 *        嘗試次數已滿（上次在這個頻率開機後沒有正常重開、而是當機或看門狗重開）→ FAILED，用基準頻率
 *        其他（IDLE、FAILED、無效）→ 基準頻率
 *    - 套用高於基準的頻率前，先自己把硬體看門狗打開（65 秒），rc 的 tw-wdt 接手前卡死也會自動重開。
 *    - PLL 值依「目標 MHz ＋ 偵測到的晶振 ＋ 開機程式設的前除頻」計算，加遮罩與範圍檢查（不再寫死 0x312）。
 * 2. 開機後提供 /proc/tw_oc：讀出實際頻率、晶振、這次開機用的是哪個頻率與原因、保留頁內容；
 *    rc（trunk/user/rc/src/tw_oc.c）寫入指令改保留頁（只寫記憶體，不寫 Flash）。
 * 3. 正常重開機（kernel_restart，含 reboot 指令、rc 的定時重開）時把嘗試次數歸零：
 *    只有「沒有經過正常關機」的重開（panic、看門狗）才會累積嘗試次數。
 * 4. 校準中、跑在還沒證明算得對的頻率時，tw_oc_flash_locked() 回 true，MTD 的抹除與寫入一律拒絕。
 *
 * 待 CR6608 前置實驗確認（docs/AUTO-OC.md 第 8 節）：
 *   - 保留頁的位址（dts 先用 0x0FDFF000：ramoops 那 1 MB 的正下方），以及正常重開、panic、看門狗重開後內容還在不在、
 *     會不會被 PB-Boot／Breed 蓋到；
 *   - 熱重開時開機程式會不會把 PLL 設回原廠值（這裡每次開機都明確寫入要用的值，兩種情況都成立）；
 *   - PLL 低 4 位元的意義（沿用已實機驗證的 0x312 的 0x2）、直接改 PLL 不等鎖定在高頻會不會偶發開不了機。
 */

#include <linux/kernel.h>
#include <linux/export.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/memblock.h>
#include <linux/mutex.h>
#include <linux/proc_fs.h>
#include <linux/reboot.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/tw_oc.h>

#include <asm/addrspace.h>
#include <asm/mach-ralink/ralink_regs.h>
#include <asm/mach-ralink/mt7621.h>

#define TW_OC_MAGIC		0x434f5754	/* "TWOC" */
#define TW_OC_VER		1
#define TW_OC_PAGE		4096
#define TW_OC_HDR		64
#define TW_OC_DATA_MAX		(TW_OC_PAGE - TW_OC_HDR)

/* 保留頁的狀態 */
enum { ST_IDLE, ST_ARMED, ST_RUNNING, ST_GOOD, ST_FAILED, ST_MAX };
/* 用途：日常、校準的「往上探」一級、校準的「確認」、校準結束（回基準頻率寫結果） */
enum { PU_NONE, PU_DAILY, PU_CAL_STEP, PU_CAL_CONFIRM, PU_CAL_FINISH, PU_MAX };
/* 核心記的失敗原因 */
enum { FA_NONE, FA_TRIES, FA_RANGE, FA_MAX };

static const char *const st_name[ST_MAX] = { "idle", "armed", "running", "good", "failed" };
static const char *const pu_name[PU_MAX] = { "none", "daily", "cal_step", "cal_confirm", "cal_finish" };
static const char *const fa_name[FA_MAX] = { "none", "tries", "range" };

/* 保留頁格式（小端，全部欄位 4 位元組對齊）。crc 涵蓋 0～59 位元組與 data 的前 data_len 位元組 */
struct tw_oc_page {
	u32 magic;
	u16 version;
	u16 size;		/* sizeof(struct tw_oc_page) */
	u32 seq;		/* 每寫一次 +1（除錯用） */
	u32 boot_count;		/* 頁面有效的開機次數（冷開機重設為 1） */
	u8 state;
	u8 purpose;
	u8 tries;		/* 核心每次套用目標頻率前 +1；正常重開機歸零；rc 確認開機成功（good）歸零 */
	u8 max_tries;		/* 嘗試次數到這個值就判定失敗（日常 2、校準 1） */
	u16 target_mhz;
	u16 applied_mhz;	/* 這次開機實際套用的頻率（核心寫） */
	u8 fail;
	u8 flags;		/* 保留 */
	u16 data_len;
	u32 rsv[8];
	u32 crc;
	char data[TW_OC_DATA_MAX];	/* rc 自己的資料（校準進度等，ASCII） */
};

static struct tw_oc_page tw_pg;		/* 記憶體裡的副本；寫回時整頁照抄到保留頁 */
static DEFINE_MUTEX(tw_lock);

static phys_addr_t tw_addr;		/* 0＝沒有保留頁（dts 沒給或檢查不過）：只用基準頻率 */
static bool tw_called;			/* tw_oc_clk_init 有沒有被呼叫（CPU 不是跑在 PLL 上就不會） */
static bool tw_usable;			/* PLL 與晶振檢查都過，可以改頻率 */
static bool tw_cold;			/* 這次開機時保留頁無效（斷電、第一次） */
static bool tw_locked;			/* 校準中、跑在未證明的頻率：拒絕寫 Flash */
static bool tw_locked_boot;		/* 開機時決定的鎖（unlock 之後用 lock 鎖回去） */
static bool tw_wdt_early;		/* 核心有沒有自己開看門狗 */
static const char *tw_reason = "not-called";
static u32 tw_xtal_mhz, tw_step_mhz, tw_base_mhz, tw_max_mhz, tw_applied;
static u32 tw_pll_boot, tw_pll_set, tw_ffiv, tw_ffrac;

static int __init tw_oc_parse_addr(char *s)
{
	unsigned long long a;

	if (s && !kstrtoull(s, 0, &a))
		tw_addr = (phys_addr_t)a;
	return 0;
}
early_param("tw_oc_addr", tw_oc_parse_addr);

/* 不用查表的 CRC-32（IEEE，跟 zlib 相同）；開機早期也能用 */
static u32 tw_crc32(u32 crc, const void *buf, size_t len)
{
	const u8 *p = buf;
	int k;

	crc = ~crc;
	while (len--) {
		crc ^= *p++;
		for (k = 0; k < 8; k++)
			crc = (crc >> 1) ^ (0xedb88320U & (0U - (crc & 1)));
	}
	return ~crc;
}

static u32 tw_pg_crc(const struct tw_oc_page *p)
{
	u32 c = tw_crc32(0, p, offsetof(struct tw_oc_page, crc));
	u16 n = min_t(u16, p->data_len, TW_OC_DATA_MAX);

	return tw_crc32(c, p->data, n);
}

/* 保留頁一律走不經快取的 KSEG1（256 MB 以內才可以，tw_oc_clk_init 會檢查） */
static void __iomem *tw_pg_io(void)
{
	return (void __iomem *)CKSEG1ADDR(tw_addr);
}

static void tw_pg_load(void)
{
	const u32 __iomem *src = tw_pg_io();
	u32 *dst = (u32 *)&tw_pg;
	int i;

	for (i = 0; i < TW_OC_PAGE / 4; i++)
		dst[i] = __raw_readl(src + i);
}

static bool tw_pg_valid(void)
{
	return tw_pg.magic == TW_OC_MAGIC && tw_pg.version == TW_OC_VER &&
	       tw_pg.size == sizeof(struct tw_oc_page) && tw_pg.data_len <= TW_OC_DATA_MAX &&
	       tw_pg.state < ST_MAX && tw_pg.purpose < PU_MAX && tw_pg.crc == tw_pg_crc(&tw_pg);
}

static void tw_pg_store(void)
{
	u32 __iomem *dst = tw_pg_io();
	const u32 *src = (const u32 *)&tw_pg;
	int i;

	if (!tw_addr)
		return;
	tw_pg.seq++;
	tw_pg.crc = tw_pg_crc(&tw_pg);
	for (i = 0; i < TW_OC_PAGE / 4; i++)
		__raw_writel(src[i], dst + i);
	wmb();
}

static void tw_pg_reset(void)
{
	memset(&tw_pg, 0, sizeof(tw_pg));
	tw_pg.magic = TW_OC_MAGIC;
	tw_pg.version = TW_OC_VER;
	tw_pg.size = sizeof(struct tw_oc_page);
	tw_pg.max_tries = 2;
}

/* 這個頻率能不能用：不低於基準、不超過 PLL 欄位能表示的範圍、跟基準差整數級 */
static bool tw_mhz_ok(u32 mhz)
{
	return tw_usable && mhz >= tw_base_mhz && mhz <= tw_max_mhz && (mhz - tw_base_mhz) % tw_step_mhz == 0;
}

/*
 * 基準頻率：CONFIG_MT7621_CPU_FREQ。可以是 MHz（"1000"），也相容 4.4 的 PLL 值寫法（"0x312"）：
 * 4.4 的值是 40 MHz 晶振、前除頻 2 時的「(fbdiv+1)×20 MHz」，0x312 → fbdiv 0x31 → 1000 MHz。
 * 低於 1000 或看不懂就用 1000（最後計畫：1000 MHz 是下限）
 */
static u32 __init tw_oc_base(void)
{
	const char *s = CONFIG_MT7621_CPU_FREQ;
	unsigned int v;

	if (kstrtouint(s, 0, &v))
		return 1000;
	if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
		v = (((v >> 4) & 0x7f) + 1) * 20;
	return v < 1000 ? 1000 : v;
}

/*
 * 硬體看門狗（TIMER 區塊，SYSC 0x100 起；計時用固定 50 MHz，不受超頻影響）。
 * 照 drivers/watchdog/mt7621_wdt.c 的 start：前除頻 1000（1 毫秒一跳）、重載值 65000（65 秒，驅動的上限）。
 * 之後 mt7621_wdt 驅動 probe 看到它在跑，會用同樣的設定停一下再重開、設 WDOG_HW_RUNNING，
 * 看門狗框架代餵到 /dev/watchdog 被打開（tw-wdt）或 watchdog.open_timeout 到期（dts 給 300 秒）。
 */
#define TW_TMR_BASE	(MT7621_SYSC_BASE + 0x100)
#define TW_TMRSTAT	0x00
#define TW_TMR1CTL	0x20
#define TW_TMR1LOAD	0x24
#define TW_TMR1_EN	BIT(7)
#define TW_TMR1_RESTART	BIT(9)

static void __init tw_oc_wdt_start(void)
{
	void __iomem *t = (void __iomem *)KSEG1ADDR(TW_TMR_BASE);

	__raw_writel(1000 << 16, t + TW_TMR1CTL);
	__raw_writel(65 * 1000, t + TW_TMR1LOAD);
	__raw_writel(TW_TMR1_RESTART, t + TW_TMRSTAT);
	__raw_writel(__raw_readl(t + TW_TMR1CTL) | TW_TMR1_EN, t + TW_TMR1CTL);
	wmb();
	tw_wdt_early = true;
}

u32 __init tw_oc_clk_init(u32 pll, u32 xtal_clk)
{
	static const u32 prediv_tbl[] = { 0, 1, 2, 2 };
	u32 curclk, prediv, step_hz, want, fbdiv, npll;
	bool wdt = false;

	tw_called = true;
	tw_pll_boot = pll;
	tw_pll_set = pll;
	tw_base_mhz = tw_oc_base();
	tw_xtal_mhz = xtal_clk / 1000000;

	curclk = rt_sysc_r32(SYSC_REG_CUR_CLK_STS);
	tw_ffiv = (curclk >> CUR_CPU_FDIV_SHIFT) & CUR_CPU_FDIV_MASK;
	tw_ffrac = (curclk >> CUR_CPU_FFRAC_SHIFT) & CUR_CPU_FFRAC_MASK;

	/* 前除頻由開機程式設定（40 MHz 晶振一般是 1 → 每級 20 MHz；25 MHz 晶振是 0 → 每級 25 MHz），這裡不改它 */
	prediv = (pll >> CPU_PLL_PREDIV_SHIFT) & CPU_PLL_PREDIV_MASK;
	step_hz = xtal_clk >> prediv_tbl[prediv];

	/* CPU 另外有分頻（ffiv≠ffrac）、每級不是整數 MHz、基準不是整數級：都是沒見過的狀態，PLL 一律不動 */
	if (tw_ffiv == 0 || tw_ffiv != tw_ffrac) {
		tw_reason = "cpu-divider";
		return pll;
	}
	if (step_hz == 0 || step_hz % 1000000) {
		tw_reason = "step-not-integer";
		return pll;
	}
	tw_step_mhz = step_hz / 1000000;
	if (tw_base_mhz % tw_step_mhz) {
		tw_reason = "base-not-multiple";
		return pll;
	}
	/* fbdiv 是 7 位元（0～127）：PLL 欄位能表示的最高頻率。最後計畫：不設 1200 之類的人為上限 */
	tw_max_mhz = (CPU_PLL_FBDIV_MASK + 1) * tw_step_mhz;
	if (tw_base_mhz > tw_max_mhz) {
		tw_reason = "base-out-of-range";
		return pll;
	}
	tw_usable = true;
	tw_reason = "base";
	want = tw_base_mhz;

	/* 保留頁：KSEG1 只到 512 MB；位址要對齊一頁，而且要確實被 memmap 保留（沒保留就可能是別人的記憶體） */
	if (tw_addr && ((tw_addr & (TW_OC_PAGE - 1)) || tw_addr + TW_OC_PAGE > 0x1c000000 ||
			!memblock_is_region_reserved(tw_addr, TW_OC_PAGE))) {
		pr_warn("tw-oc: 保留頁位址 %pa 沒有對齊、超出範圍或沒有被保留，不使用\n", &tw_addr);
		tw_addr = 0;
	}
	if (!tw_addr) {
		tw_reason = "no-page";
	} else {
		tw_pg_load();
		if (!tw_pg_valid()) {
			tw_cold = true;
			tw_pg_reset();
			tw_pg.boot_count = 1;
			tw_reason = "cold";
		} else {
			tw_pg.boot_count++;
			if (tw_pg.max_tries < 1 || tw_pg.max_tries > 5)
				tw_pg.max_tries = 2;
			switch (tw_pg.state) {
			case ST_ARMED:
			case ST_RUNNING:
			case ST_GOOD:
				if (tw_pg.target_mhz == tw_base_mhz) {
					/* 校準結束回基準頻率寫結果、或日常就是基準：不算嘗試 */
					tw_pg.state = ST_RUNNING;
					tw_pg.tries = 0;
					tw_reason = "target-is-base";
				} else if (!tw_mhz_ok(tw_pg.target_mhz)) {
					tw_pg.state = ST_FAILED;
					tw_pg.fail = FA_RANGE;
					tw_reason = "target-out-of-range";
				} else if (tw_pg.state != ST_ARMED && tw_pg.tries >= tw_pg.max_tries) {
					/* 上次（或上幾次）在目標頻率開機後沒有正常重開：當機、panic、看門狗 */
					tw_pg.state = ST_FAILED;
					tw_pg.fail = FA_TRIES;
					tw_reason = "tries-exceeded";
				} else {
					if (tw_pg.state == ST_ARMED)
						tw_pg.tries = 0;
					tw_pg.tries++;
					tw_pg.state = ST_RUNNING;
					tw_pg.fail = FA_NONE;
					want = tw_pg.target_mhz;
					wdt = want > tw_base_mhz;
					tw_reason = "target";
				}
				break;
			default:
				tw_reason = tw_pg.state == ST_FAILED ? "failed" : "idle";
				break;
			}
		}
		tw_pg.applied_mhz = want;
		tw_locked = want != tw_base_mhz &&
			    (tw_pg.purpose == PU_CAL_STEP || tw_pg.purpose == PU_CAL_CONFIRM);
		tw_locked_boot = tw_locked;
		tw_pg_store();
	}

	fbdiv = want / tw_step_mhz - 1;
	/* 只動 0～10 位元：fbdiv（4～10）與低 4 位元（沿用 0x312 的 0x2）。前除頻（12～13）與其他位元保持開機程式的值 */
	npll = (pll & ~0x7ffU) | ((fbdiv & CPU_PLL_FBDIV_MASK) << CPU_PLL_FBDIV_SHIFT) | 0x2;

	if (wdt)
		tw_oc_wdt_start();
	rt_memc_w32(npll, MEMC_REG_CPU_PLL);
	tw_pll_set = npll;
	tw_applied = want;
	return npll;
}

bool tw_oc_flash_locked(void)
{
	return READ_ONCE(tw_locked);
}
EXPORT_SYMBOL(tw_oc_flash_locked);

/* ---------- /proc/tw_oc ---------- */

static int tw_proc_show(struct seq_file *m, void *v)
{
	u32 cur = 0;

	if (tw_called && tw_ffiv) {
		u32 pll = rt_memc_r32(MEMC_REG_CPU_PLL);
		static const u32 prediv_tbl[] = { 0, 1, 2, 2 };
		u32 fb = (pll >> CPU_PLL_FBDIV_SHIFT) & CPU_PLL_FBDIV_MASK;
		u32 pd = (pll >> CPU_PLL_PREDIV_SHIFT) & CPU_PLL_PREDIV_MASK;

		cur = (((fb + 1) * tw_xtal_mhz) >> prediv_tbl[pd]) / tw_ffiv * tw_ffrac;
	}

	mutex_lock(&tw_lock);
	seq_printf(m, "version=%d\n", TW_OC_VER);
	seq_printf(m, "enabled=%d\n", tw_usable && tw_addr ? 1 : 0);
	seq_printf(m, "usable=%d\n", tw_usable ? 1 : 0);
	seq_printf(m, "reason=%s\n", tw_reason);
	seq_printf(m, "addr=0x%08llx\n", (unsigned long long)tw_addr);
	seq_printf(m, "xtal_mhz=%u\n", tw_xtal_mhz);
	seq_printf(m, "step_mhz=%u\n", tw_step_mhz);
	seq_printf(m, "base_mhz=%u\n", tw_base_mhz);
	seq_printf(m, "max_mhz=%u\n", tw_max_mhz);
	seq_printf(m, "applied_mhz=%u\n", tw_applied);
	seq_printf(m, "cpu_mhz=%u\n", cur);
	seq_printf(m, "pll_boot=0x%08x\n", tw_pll_boot);
	seq_printf(m, "pll_set=0x%08x\n", tw_pll_set);
	seq_printf(m, "boot=%s\n", tw_cold ? "cold" : "warm");
	seq_printf(m, "flash_locked=%d\n", tw_locked ? 1 : 0);
	seq_printf(m, "wdt_early=%d\n", tw_wdt_early ? 1 : 0);
	if (tw_addr) {
		seq_printf(m, "state=%s\n", st_name[tw_pg.state < ST_MAX ? tw_pg.state : 0]);
		seq_printf(m, "purpose=%s\n", pu_name[tw_pg.purpose < PU_MAX ? tw_pg.purpose : 0]);
		seq_printf(m, "tries=%u\n", tw_pg.tries);
		seq_printf(m, "max_tries=%u\n", tw_pg.max_tries);
		seq_printf(m, "target_mhz=%u\n", tw_pg.target_mhz);
		seq_printf(m, "fail=%s\n", fa_name[tw_pg.fail < FA_MAX ? tw_pg.fail : 0]);
		seq_printf(m, "boot_count=%u\n", tw_pg.boot_count);
		seq_printf(m, "seq=%u\n", tw_pg.seq);
		seq_puts(m, "data=");
		seq_write(m, tw_pg.data, min_t(u16, tw_pg.data_len, TW_OC_DATA_MAX));
		seq_putc(m, '\n');
	}
	mutex_unlock(&tw_lock);
	return 0;
}

static int tw_proc_open(struct inode *inode, struct file *file)
{
	return single_open_size(file, tw_proc_show, NULL, TW_OC_PAGE + 1024);
}

static int tw_find(const char *const *tab, int n, const char *s)
{
	int i;

	for (i = 0; i < n; i++)
		if (!strcmp(tab[i], s))
			return i;
	return -1;
}

/*
 * 寫入指令（一次一行）：
 *   arm <daily|cal_step|cal_confirm|cal_finish> <MHz> <最多嘗試次數 1～5>   下次開機要用的頻率
 *   good                       這個頻率開機後已經確認正常（嘗試次數歸零）
 *   idle                       之後都用基準頻率
 *   data <文字>                rc 自己的資料（可列印 ASCII，最多 4032 位元組；取代舊的）
 *   unlock                     解除這次開機的 Flash 寫入鎖（救援用；rc 在剛通過測試的頻率記錄校準進度時也會短暫解除）
 *   lock                       恢復開機時決定的 Flash 寫入鎖（unlock 之後用）
 * 只改記憶體裡的保留頁，不寫 Flash。保留頁不能用時回 -ENODEV，參數不對回 -EINVAL
 */
static ssize_t tw_proc_write(struct file *file, const char __user *ubuf, size_t len, loff_t *ppos)
{
	char *buf, *cmd, *arg;
	ssize_t ret = len;
	int i;

	if (len == 0 || len > TW_OC_PAGE)
		return -EINVAL;
	buf = memdup_user_nul(ubuf, len);
	if (IS_ERR(buf))
		return PTR_ERR(buf);
	while (len && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
		buf[--len] = 0;
	cmd = buf;
	arg = strchr(buf, ' ');
	if (arg)
		*arg++ = 0;

	mutex_lock(&tw_lock);
	if (!strcmp(cmd, "unlock")) {
		WRITE_ONCE(tw_locked, false);
		goto out;
	}
	if (!strcmp(cmd, "lock")) {
		WRITE_ONCE(tw_locked, tw_locked_boot);
		goto out;
	}
	if (!tw_addr || !tw_usable) {
		ret = -ENODEV;
		goto out;
	}
	if (!strcmp(cmd, "arm") && arg) {
		char pu[16];
		unsigned int mhz, tries;

		if (sscanf(arg, "%15s %u %u", pu, &mhz, &tries) != 3 || tries < 1 || tries > 5 ||
		    (i = tw_find(pu_name, PU_MAX, pu)) <= PU_NONE || !tw_mhz_ok(mhz)) {
			ret = -EINVAL;
			goto out;
		}
		tw_pg.state = ST_ARMED;
		tw_pg.purpose = i;
		tw_pg.target_mhz = mhz;
		tw_pg.max_tries = tries;
		tw_pg.tries = 0;
		tw_pg.fail = FA_NONE;
	} else if (!strcmp(cmd, "good")) {
		if (tw_pg.state == ST_RUNNING || tw_pg.state == ST_GOOD) {
			tw_pg.state = ST_GOOD;
			tw_pg.tries = 0;
		}
	} else if (!strcmp(cmd, "idle")) {
		tw_pg.state = ST_IDLE;
		tw_pg.purpose = PU_NONE;
		tw_pg.target_mhz = tw_base_mhz;
		tw_pg.tries = 0;
		tw_pg.fail = FA_NONE;
	} else if (!strcmp(cmd, "data")) {
		size_t n = arg ? strlen(arg) : 0;

		if (n > TW_OC_DATA_MAX) {
			ret = -E2BIG;
			goto out;
		}
		for (i = 0; i < n; i++)
			if (arg[i] < 0x20 || arg[i] > 0x7e) {
				ret = -EINVAL;
				goto out;
			}
		memset(tw_pg.data, 0, sizeof(tw_pg.data));
		if (n)
			memcpy(tw_pg.data, arg, n);
		tw_pg.data_len = n;
	} else {
		ret = -EINVAL;
		goto out;
	}
	tw_pg_store();
out:
	mutex_unlock(&tw_lock);
	kfree(buf);
	return ret;
}

static const struct proc_ops tw_proc_ops = {
	.proc_open = tw_proc_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
	.proc_write = tw_proc_write,
};

/* 正常重開機：嘗試次數歸零（使用者按重開、定時重開、rc 換頻率都會走這裡；panic 與看門狗不會） */
static int tw_oc_reboot(struct notifier_block *nb, unsigned long action, void *data)
{
	if (!tw_addr || !tw_usable)
		return NOTIFY_DONE;
	if (!mutex_trylock(&tw_lock))
		return NOTIFY_DONE;
	if ((tw_pg.state == ST_RUNNING || tw_pg.state == ST_GOOD) && tw_pg.tries) {
		tw_pg.tries = 0;
		tw_pg_store();
	}
	mutex_unlock(&tw_lock);
	return NOTIFY_DONE;
}

static struct notifier_block tw_oc_reboot_nb = {
	.notifier_call = tw_oc_reboot,
};

static int __init tw_oc_late_init(void)
{
	BUILD_BUG_ON(sizeof(struct tw_oc_page) != TW_OC_PAGE);
	BUILD_BUG_ON(offsetof(struct tw_oc_page, data) != TW_OC_HDR);

	proc_create("tw_oc", 0644, NULL, &tw_proc_ops);
	register_reboot_notifier(&tw_oc_reboot_nb);

	/* 跑在基準以上（或校準中）時，核心 oops 一律當成當機處理：1 秒後重開，讓嘗試次數記得到 */
	if (tw_applied > tw_base_mhz || tw_locked) {
		panic_on_oops = 1;
		if (panic_timeout == 0)
			panic_timeout = 1;
	}
	pr_info("tw-oc: CPU %u MHz（基準 %u、晶振 %u、每級 %u、上限 %u MHz），原因 %s，%s開機，保留頁 %pa%s%s\n",
		tw_applied, tw_base_mhz, tw_xtal_mhz, tw_step_mhz, tw_max_mhz, tw_reason,
		tw_cold ? "冷" : "熱", &tw_addr, tw_wdt_early ? "，看門狗已提早啟動" : "",
		tw_locked ? "，校準中：Flash 寫入已鎖住" : "");
	return 0;
}
late_initcall(tw_oc_late_init);
