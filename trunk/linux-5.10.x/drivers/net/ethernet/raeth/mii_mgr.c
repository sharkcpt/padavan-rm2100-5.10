/* Copyright  2016 MediaTek Inc.
 * Author: Carlos Huang <carlos.huang@mediatek.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */
#include "mii_mgr.h"

/* padavan-tw：MT7530 交換器的暫存器（phy_addr 31）要分三次 MDIO 存取：先寫頁、再讀寫低 16 位元、高 16 位元。
 * 原本每一次各自上鎖（mdio_lock），三次之間沒有保護：連線變化中斷（gsw_interrupt）、ei_open 的
 * esw_ioctl_init_post、rc 的 ioctl 只要有兩個同時存取，頁就會被對方換掉，資料讀寫到別的暫存器
 * （例如 VLAN 表、埠隔離寫錯位置）。整組三次存取用這把鎖包起來 */
static DEFINE_SPINLOCK(tw_mii_seq_lock);

void set_an_polling(u32 an_status)
{
	if (an_status == 1)
		*(unsigned long *)(ESW_PHY_POLLING) |= (1 << 31);
	else
		*(unsigned long *)(ESW_PHY_POLLING) &= ~(1 << 31);
}

u32 __mii_mgr_read(u32 phy_addr, u32 phy_register, u32 *read_data)
{
	u32 status = 0;
	u32 rc = 0;
	unsigned long t_start = jiffies;
	u32 data = 0;
	struct END_DEVICE *ei_local = netdev_priv(dev_raether);
	unsigned long flags;

	spin_lock_irqsave(&ei_local->mdio_lock, flags);
	/* We enable mdio gpio purpose register, and disable it when exit. */
	enable_mdio(1);

	/* make sure previous read operation is complete */
	while (1) {
		/* 0 : Read/write operation complete */
		if (!(sys_reg_read(MDIO_PHY_CONTROL_0) & (0x1 << 31))) {
			break;
		} else if (time_after(jiffies, t_start + 5 * HZ)) {
			enable_mdio(0);
			rc = 0;
			pr_err("\n MDIO Read operation is ongoing !!\n");
			goto out;
		}
	}

	data =
	    (0x01 << 16) | (0x02 << 18) | (phy_addr << 20) | (phy_register <<
							      25);
	sys_reg_write(MDIO_PHY_CONTROL_0, data);
	sys_reg_write(MDIO_PHY_CONTROL_0, (data | (1 << 31)));

	/* make sure read operation is complete */
	t_start = jiffies;
	while (1) {
		if (!(sys_reg_read(MDIO_PHY_CONTROL_0) & (0x1 << 31))) {
			status = sys_reg_read(MDIO_PHY_CONTROL_0);
			*read_data = (u32)(status & 0x0000FFFF);

			enable_mdio(0);
			rc = 1;
			goto out;
		} else if (time_after(jiffies, t_start + 5 * HZ)) {
			enable_mdio(0);
			rc = 0;
			pr_err
			    ("\n MDIO Read operation Time Out!!\n");
			goto out;
		}
	}
out:
	spin_unlock_irqrestore(&ei_local->mdio_lock, flags);
	return rc;
}

u32 __mii_mgr_write(u32 phy_addr, u32 phy_register, u32 write_data)
{
	unsigned long t_start = jiffies;
	u32 data;
	u32 rc = 0;
	struct END_DEVICE *ei_local = netdev_priv(dev_raether);
	unsigned long flags;

	spin_lock_irqsave(&ei_local->mdio_lock, flags);
	enable_mdio(1);

	/* make sure previous write operation is complete */
	while (1) {
		if (!(sys_reg_read(MDIO_PHY_CONTROL_0) & (0x1 << 31))) {
			break;
		} else if (time_after(jiffies, t_start + 5 * HZ)) {
			enable_mdio(0);
			rc = 0;
			pr_err("\n MDIO Write operation ongoing\n");
			goto out;
		}
	}

	data =
	    (0x01 << 16) | (1 << 18) | (phy_addr << 20) | (phy_register << 25) |
	    write_data;
	sys_reg_write(MDIO_PHY_CONTROL_0, data);
	sys_reg_write(MDIO_PHY_CONTROL_0, (data | (1 << 31))); /*start*/
	/* pr_err("\n Set Command [0x%08X] to PHY !!\n",MDIO_PHY_CONTROL_0); */

	t_start = jiffies;

	/* make sure write operation is complete */
	while (1) {
		if (!(sys_reg_read(MDIO_PHY_CONTROL_0) & (0x1 << 31))) {
			enable_mdio(0);
			rc = 1;
			goto out;
		} else if (time_after(jiffies, t_start + 5 * HZ)) {
			enable_mdio(0);
			rc = 0;
			pr_err("\n MDIO Write operation Time Out\n");
			goto out;
		}
	}
out:
	spin_unlock_irqrestore(&ei_local->mdio_lock, flags);
	return rc;
}

u32 mii_mgr_read(u32 phy_addr, u32 phy_register, u32 *read_data)
{
	struct END_DEVICE *ei_local = netdev_priv(dev_raether);
	u32 low_word;
	u32 high_word;
	u32 an_status = 0;
	unsigned long seq_flags;

	if ((ei_local->architecture &
	     (GE1_RGMII_FORCE_1000 | GE1_TRGMII_FORCE_2000 |
	      GE1_TRGMII_FORCE_2600)) && (phy_addr == 31)) {
		spin_lock_irqsave(&tw_mii_seq_lock, seq_flags);
		an_status = (*(unsigned long *)(ESW_PHY_POLLING) & (1 << 31));
		if (an_status)
			set_an_polling(0);
		if (__mii_mgr_write
		    (phy_addr, 0x1f, ((phy_register >> 6) & 0x3FF))) {
			if (__mii_mgr_read
			    (phy_addr, (phy_register >> 2) & 0xF, &low_word)) {
				if (__mii_mgr_read
				    (phy_addr, (0x1 << 4), &high_word)) {
					*read_data =
					    (high_word << 16) | (low_word &
								 0xFFFF);
					if (an_status)
						set_an_polling(1);
					spin_unlock_irqrestore(&tw_mii_seq_lock, seq_flags);
					return 1;
				}
			}
		}
		if (an_status)
			set_an_polling(1);
		spin_unlock_irqrestore(&tw_mii_seq_lock, seq_flags);
	} else {
		if (__mii_mgr_read(phy_addr, phy_register, read_data))
			return 1;
	}
	return 0;
}
EXPORT_SYMBOL(mii_mgr_read);

u32 mii_mgr_write(u32 phy_addr, u32 phy_register, u32 write_data)
{
	struct END_DEVICE *ei_local = netdev_priv(dev_raether);
	u32 an_status = 0;
	unsigned long seq_flags;

	if ((ei_local->architecture &
	     (GE1_RGMII_FORCE_1000 | GE1_TRGMII_FORCE_2000 |
	      GE1_TRGMII_FORCE_2600)) && (phy_addr == 31)) {
		spin_lock_irqsave(&tw_mii_seq_lock, seq_flags);
		an_status = (*(unsigned long *)(ESW_PHY_POLLING) & (1 << 31));
		if (an_status)
			set_an_polling(0);
		if (__mii_mgr_write
		    (phy_addr, 0x1f, (phy_register >> 6) & 0x3FF)) {
			if (__mii_mgr_write
			    (phy_addr, ((phy_register >> 2) & 0xF),
			     write_data & 0xFFFF)) {
				if (__mii_mgr_write
				    (phy_addr, (0x1 << 4), write_data >> 16)) {
					if (an_status)
						set_an_polling(1);
					spin_unlock_irqrestore(&tw_mii_seq_lock, seq_flags);
					return 1;
				}
			}
		}
		if (an_status)
			set_an_polling(1);
		spin_unlock_irqrestore(&tw_mii_seq_lock, seq_flags);
	} else {
		if (__mii_mgr_write(phy_addr, phy_register, write_data))
			return 1;
	}

	return 0;
}
EXPORT_SYMBOL(mii_mgr_write);

u32 mii_mgr_cl45_set_address(u32 port_num, u32 dev_addr, u32 reg_addr)
{
	u32 rc = 0;
	unsigned long t_start = jiffies;
	u32 data = 0;

	enable_mdio(1);

	while (1) {
		if (!(sys_reg_read(MDIO_PHY_CONTROL_0) & (0x1 << 31))) {
			break;
		} else if (time_after(jiffies, t_start + 5 * HZ)) {
			enable_mdio(0);
			pr_err("\n MDIO Read operation is ongoing !!\n");
			return rc;
		}
	}
	data =
	    (dev_addr << 25) | (port_num << 20) | (0x00 << 18) | (0x00 << 16) |
	    reg_addr;
	sys_reg_write(MDIO_PHY_CONTROL_0, data);
	sys_reg_write(MDIO_PHY_CONTROL_0, (data | (1 << 31)));

	t_start = jiffies;
	while (1) {
		if (!(sys_reg_read(MDIO_PHY_CONTROL_0) & (0x1 << 31))) {
			enable_mdio(0);
			return 1;
		} else if (time_after(jiffies, t_start + 5 * HZ)) {
			enable_mdio(0);
			pr_err("\n MDIO Write operation Time Out\n");
			return 0;
		}
	}
}

u32 mii_mgr_read_cl45(u32 port_num, u32 dev_addr, u32 reg_addr, u32 *read_data)
{
	u32 status = 0;
	u32 rc = 0;
	unsigned long t_start = jiffies;
	u32 data = 0;
	struct END_DEVICE *ei_local = netdev_priv(dev_raether);
	unsigned long flags;

	spin_lock_irqsave(&ei_local->mdio_lock, flags);
	/* set address first */
	mii_mgr_cl45_set_address(port_num, dev_addr, reg_addr);
	/* udelay(10); */

	enable_mdio(1);

	while (1) {
		if (!(sys_reg_read(MDIO_PHY_CONTROL_0) & (0x1 << 31))) {
			break;
		} else if (time_after(jiffies, t_start + 5 * HZ)) {
			enable_mdio(0);
			rc = 0;
			pr_err("\n MDIO Read operation is ongoing !!\n");
			goto out;
		}
	}
	data =
	    (dev_addr << 25) | (port_num << 20) | (0x03 << 18) | (0x00 << 16) |
	    reg_addr;
	sys_reg_write(MDIO_PHY_CONTROL_0, data);
	sys_reg_write(MDIO_PHY_CONTROL_0, (data | (1 << 31)));
	t_start = jiffies;
	while (1) {
		if (!(sys_reg_read(MDIO_PHY_CONTROL_0) & (0x1 << 31))) {
			*read_data =
			    (sys_reg_read(MDIO_PHY_CONTROL_0) & 0x0000FFFF);
			enable_mdio(0);
			rc = 1;
			goto out;
		} else if (time_after(jiffies, t_start + 5 * HZ)) {
			enable_mdio(0);
			rc = 0;
			pr_err
			    ("\n MDIO Read operation Time Out!!\n");
			goto out;
		}
		status = sys_reg_read(MDIO_PHY_CONTROL_0);
	}
out:
	spin_unlock_irqrestore(&ei_local->mdio_lock, flags);
	return rc;
}

u32 mii_mgr_write_cl45(u32 port_num, u32 dev_addr, u32 reg_addr, u32 write_data)
{
	u32 rc = 0;
	unsigned long t_start = jiffies;
	u32 data = 0;
	struct END_DEVICE *ei_local = netdev_priv(dev_raether);
	unsigned long flags;

	spin_lock_irqsave(&ei_local->mdio_lock, flags);
	/* set address first */
	mii_mgr_cl45_set_address(port_num, dev_addr, reg_addr);
	/* udelay(10); */

	enable_mdio(1);
	while (1) {
		if (!(sys_reg_read(MDIO_PHY_CONTROL_0) & (0x1 << 31))) {
			break;
		} else if (time_after(jiffies, t_start + 5 * HZ)) {
			enable_mdio(0);
			rc = 0;
			pr_err("\n MDIO Read operation is ongoing !!\n");
			goto out;
		}
	}

	data =
	    (dev_addr << 25) | (port_num << 20) | (0x01 << 18) | (0x00 << 16) |
	    write_data;
	sys_reg_write(MDIO_PHY_CONTROL_0, data);
	sys_reg_write(MDIO_PHY_CONTROL_0, (data | (1 << 31)));

	t_start = jiffies;

	while (1) {
		if (!(sys_reg_read(MDIO_PHY_CONTROL_0) & (0x1 << 31))) {
			enable_mdio(0);
			rc = 1;
			goto out;
		} else if (time_after(jiffies, t_start + 5 * HZ)) {
			enable_mdio(0);
			rc = 0;
			pr_err("\n MDIO Write operation Time Out\n");
			goto out;
		}
	}
out:
	spin_unlock_irqrestore(&ei_local->mdio_lock, flags);
	return rc;
}
