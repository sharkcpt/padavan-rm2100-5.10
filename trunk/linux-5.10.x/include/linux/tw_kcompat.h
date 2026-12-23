/* SPDX-License-Identifier: GPL-2.0 */
/*
 * padavan-tw：原廠驅動（raeth、hw_nat、foe_hook、mt76x2_ap、mt76x3_ap）跨核心版本用的相容巨集。
 * 同一份原始碼要在 4.4（正式版）與 5.10（移植中）都編得過；4.4 上展開後跟原本的寫法一樣。
 */
#ifndef _TW_KCOMPAT_H
#define _TW_KCOMPAT_H

#include <linux/version.h>
#include <linux/timer.h>
#include <linux/uaccess.h>
#include <linux/if_vlan.h>
#include <linux/proc_fs.h>
#include <linux/fs.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>

/* access_ok：5.0 起少了第一個參數 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,0,0)
#define tw_access_ok(type, addr, size)	(!!access_ok(addr, size))
#else
#define tw_access_ok(type, addr, size)	(!!access_ok(type, addr, size))
#endif

/* 計時器：4.15 起回呼收到的是 struct timer_list *。只給「不用 data」的計時器用 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,15,0)
#define TW_TIMER_ARG			struct timer_list *tw_unused
#define tw_timer_init(t, fn)		timer_setup(t, fn, 0)
#else
#define TW_TIMER_ARG			unsigned long tw_unused
#define tw_timer_init(t, fn)		do { init_timer(t); (t)->function = (fn); } while (0)
#endif

/* 讀寫檔案：4.14 起 kernel_read／kernel_write 帶 loff_t *，不需要 set_fs */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,14,0)
#define tw_file_read(f, buf, len)	kernel_read(f, buf, len, &(f)->f_pos)
#define tw_file_write(f, buf, len)	kernel_write(f, buf, len, &(f)->f_pos)
#else
#define tw_file_read(f, buf, len)	__vfs_read(f, buf, len, &(f)->f_pos)
#define tw_file_write(f, buf, len)	__vfs_write(f, buf, len, &(f)->f_pos)
#endif

/* 傳送時間戳：4.7 起沒有 dev->trans_start */
#if LINUX_VERSION_CODE < KERNEL_VERSION(4,7,0)
#define netif_trans_update(dev)		((dev)->trans_start = jiffies)
#endif

/* skb 分段：5.4 起 skb_frag_t 改成 bio_vec，不能直接取欄位 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5,4,0)
#define skb_frag_off(frag)		((frag)->page_offset)
#endif

/* /proc：5.6 起用 struct proc_ops */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,6,0)
#define TW_PROC_OPS			struct proc_ops
#define TW_PROC_OWNER
#define TW_PROC_OPEN			.proc_open
#define TW_PROC_READ			.proc_read
#define TW_PROC_WRITE			.proc_write
#define TW_PROC_LSEEK			.proc_lseek
#define TW_PROC_RELEASE			.proc_release
#define TW_PROC_IOCTL			.proc_ioctl
#else
#define TW_PROC_OPS			struct file_operations
#define TW_PROC_OWNER			.owner = THIS_MODULE,
#define TW_PROC_OPEN			.open
#define TW_PROC_READ			.read
#define TW_PROC_WRITE			.write
#define TW_PROC_LSEEK			.llseek
#define TW_PROC_RELEASE			.release
#define TW_PROC_IOCTL			.unlocked_ioctl
#endif

#endif /* _TW_KCOMPAT_H */
