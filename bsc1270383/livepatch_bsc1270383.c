/*
 * livepatch_bsc1270383
 *
 * Fix for CVE-2026-52986, bsc#1270383
 *
 *  Copyright (c) 2026 SUSE
 *  Author: Fernando Gonzalez <fernando.gonzalez@suse.com>
 *
 *  Based on the original Linux kernel code. Other copyrights apply.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <http://www.gnu.org/licenses/>.
 */

#include "livepatch_bsc1270383.h"

int livepatch_bsc1270383_init(void)
{

	int ret;

	ret = bsc1270383_net_netfilter_nf_conntrack_sip_init();
	if (ret)
		return ret;

	ret = bsc1270383_net_netfilter_nf_nat_sip_init();
	if (ret)
		return ret;

	return 0;
}

void livepatch_bsc1270383_cleanup(void)
{
	bsc1270383_net_netfilter_nf_conntrack_sip_cleanup();

	bsc1270383_net_netfilter_nf_nat_sip_cleanup();

}

