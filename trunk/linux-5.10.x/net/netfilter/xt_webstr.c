/* Kernel module to match a string into a packet.
 *
 * Copyright (C) 2000 Emmanuel Roger  <winfield@freegates.be>
 *
 * ChangeLog
 *	19.02.2002: Gianni Tedesco <gianni@ecsc.co.uk>
 *		Fixed SMP re-entrancy problem using per-cpu data areas
 *		for the skip/shift tables.
 *	02.05.2001: Gianni Tedesco <gianni@ecsc.co.uk>
 *		Fixed kernel panic, due to overrunning boyer moore string
 *		tables. Also slightly tweaked heuristic for deciding what
 * 		search algo to use.
 * 	27.01.2001: Gianni Tedesco <gianni@ecsc.co.uk>
 * 		Implemented Boyer Moore Sublinear search algorithm
 * 		alongside the existing linear search based on memcmp().
 * 		Also a quick check to decide which method to use on a per
 * 		packet basis.
 * Download location
 *               http://svn.dd-wrt.com:8000/browser//src/linux/xscale/linux-2.6.34.6/net/ipv4/netfilter
 */

/* Kernel module to match a http header string into a packet.
 *
 * Copyright (C) 2009 - 2010, CyberTAN Corporation
 *
 * All Rights Reserved.
 * You can redistribute it and/or modify it under the terms of the GPL v2
 *
 * THIS SOFTWARE IS OFFERED "AS IS", AND CYBERTAN GRANTS NO WARRANTIES OF ANY
 * KIND, EXPRESS OR IMPLIED, BY STATUTE, COMMUNICATION OR OTHERWISE. CYBERTAN
 * SPECIFICALLY DISCLAIMS ANY IMPLIED WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A SPECIFIC PURPOSE OR NON INFRINGEMENT CONCERNING THIS SOFTWARE.
 *
 * Description:
 *   This is kernel module for web content inspection. It was derived from
 *   'string' match module, declared as above.
 *
 *   The module follows the Netfilter framework, called extended packet
 *   matching modules.
 * Restriction:
 *            Can not search https headers, higly recomended to use  tinyproxy server to block contents
 ******************************************************************************************************
 Includes Intel Corporation's changes/modifications dated: 02.11.2011
 Changed/modified portions :
 * -  X-tables API adapted for kernel 2.6.39
 * - added, improved Debug prints
 * - Kernel warning /complains of a too big stack size in the xt_webstr_match() function fixed
 * - copy from packet sk_buff removed, search is done directly in the tcp payload (optimization)
 * Copyright © 2011-2014, Intel Corporation.
 ******************************************************************************************************

 */



#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/tcp.h>

#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv4/ip_tables.h>
#include <linux/netfilter_ipv6/ip6_tables.h>
#include <linux/netfilter/xt_webstr.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,10,0)
#define TW_PAR_FAMILY(p)	xt_family(p)
#else
#define TW_PAR_FAMILY(p)	((p)->family)
#endif

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Gianni Tedesco <gianni@ecsc.co.uk>");
MODULE_ALIAS("ip6t_webstr");
MODULE_ALIAS("ipt_webstr");

//MODULE_DESCRIPTION("Xtables: match --url or --host parameter in http header IPv4");
#define	isdigit(x) ((x) >= '0' && (x) <= '9')
#define	isupper(x) (((unsigned)(x) >= 'A') && ((unsigned)(x) <= 'Z'))
#define	islower(x) (((unsigned)(x) >= 'a') && ((unsigned)(x) <= 'z'))
#define	isalpha(x) (isupper(x) || islower(x))
#define	toupper(x) (isupper(x) ? (x) : (x) - 'a' + 'A')
#define tolower(x) (isupper(x) ? ((x) - 'A' + 'a') : (x))

#define split(word, wordlist, next, delim) \
    for (next = wordlist, \
	strncpy(word, next, sizeof(word)), \
	word[(next=strstr(next, delim)) ? strstr(word, delim) - word : sizeof(word) - 1] = '\0', \
	next = next ? next + sizeof(delim) - 1 : NULL ; \
	strlen(word); \
	next = next ? : "", \
	strncpy(word, next, sizeof(word)), \
	word[(next=strstr(next, delim)) ? strstr(word, delim) - word : sizeof(word) - 1] = '\0', \
	next = next ? next + sizeof(delim) - 1 : NULL)

#define URLSIZE 	1024
#define WORDSIZE 	256
#define HOSTSIZE 	256


/* Flags for get_http_info() */
#define HTTP_HOST	0x01
#define HTTP_URL	0x02
/* Flags for mangle_http_header() */
#define HTTP_COOKIE	0x04

//#define DEBUG
#ifdef DEBUG
#define DEBUGP printk
#define PRINTK_LEVEL KERN_CRIT
#else
#define PRINTK_LEVEL
#define DEBUGP( PRINTK_LEVEL, format, args...)
#endif

typedef struct httpinfo {
    char  host[HOSTSIZE];
    int hostlen;
    char  url[URLSIZE];
    int urllen;
} httpinfo_t;
/* padavan-tw：原本是一個全域的 htinfo，MT7621 四個執行緒同時過濾封包會互相蓋掉 host／url。
 * 改成每顆 CPU 一份，用的時候關 BH（同一顆 CPU 上的軟中斷也不會插進來）。放堆疊會太大（1.3K） */
static DEFINE_PER_CPU(httpinfo_t, htinfo_pcpu);

/* Return 1 for match, 0 for accept, -1 for partial. */
static int find_pattern2(const char *data, size_t dlen,
	const char *pattern, size_t plen,
	char term,
	unsigned int *numoff,
	unsigned int *numlen)
{
    size_t i, j, k;
    int state = 0;
    *numoff = *numlen = 0;

    DEBUGP( PRINTK_LEVEL "%s: pattern = '%s', dlen = %u\n",__FUNCTION__, pattern, dlen);
    if (dlen == 0)
	return 0;

    if (dlen <= plen) {	/* Short packet: try for partial? */
	if (strncasecmp(data, pattern, dlen) == 0)
	    return -1;
	else 
	    return 0;
    }
    for (i = 0; i <= (dlen - plen); i++) {
	/* DFA : \r\n\r\n :: 1234 */
	if (*(data + i) == '\r') {
	    if (!(state % 2)) state++;	/* forwarding move */
	    else state = 0;		/* reset */
	}
	else if (*(data + i) == '\n') {
	    if (state % 2) state++;
	    else state = 0;
	}
	else state = 0;

	if (state >= 4)
	    break;

	/* pattern compare */
	if (memcmp(data + i, pattern, plen ) != 0)
	    continue;

	/* Here, it means patten match!! */
	*numoff=i + plen;
	for (j = *numoff, k = 0; j < dlen && data[j] != term; j++, k++)
	    ;
	if (j >= dlen) return -1 ;	/* no terminal char（原本先讀 data[j] 才比界限，會讀過頭一個位元組） */

	*numlen = k;
	return 1;
    }
    return 0;
}

static int mangle_http_header(int flags, unsigned char *data, unsigned int datalen)
{
    int found, offset, len;
    int ret = 0;


    DEBUGP( PRINTK_LEVEL "%s: seq=%u\n", __FUNCTION__, ntohl(tcph->seq));

    /* Basic checking, is it HTTP packet? */
    if (datalen < 10)
	return ret;	/* Not enough length, ignore it */
    if (memcmp(data, "GET ", sizeof("GET ") - 1) != 0 &&
        memcmp(data, "POST ", sizeof("POST ") - 1) != 0 &&
        memcmp(data, "HEAD ", sizeof("HEAD ") - 1) != 0)
	return ret;	/* Pass it */

    /* COOKIE modification */
    if (flags & HTTP_COOKIE) {
	found = find_pattern2(data, datalen, "Cookie: ", 
		sizeof("Cookie: ")-1, '\r', &offset, &len);
	if (found) {
	    char c;
	    offset -= (sizeof("Cookie: ") - 1);
	    /* Swap the 2rd and 4th bit */
	    c = *(data + offset + 2) ;
	    *(data + offset + 2) = *(data + offset + 4) ;
	    *(data + offset + 4) = c ;
	    ret++;
	}
    }

    return ret;
}

static int get_http_info(int flags, httpinfo_t *info, const unsigned char *data, unsigned int datalen)
{
    int found, offset;
    int hostlen = 0, pathlen;	/* 只要 URL 不要 HOST 時（擋 Java／ActiveX）原本沒有初值 */
    int ret = 0;

    info->host[0] = 0;
    info->hostlen = 0;
    info->url[0] = 0;
    info->urllen = 0;	/* 只找到 Host 沒找到 GET 時，不能留著上一個封包的 url */

    /* Basic checking, is it HTTP packet? */
    if (datalen < 10)
    {
        #ifdef DEBUG
            DEBUGP( PRINTK_LEVEL "%s: Error ?SYN? datalen <10 datalen=%d\n", __FUNCTION__ ,datalen);
        #endif
	return ret;	/* Not enough length, ignore it */
    }
    if (memcmp(data, "GET ", sizeof("GET ") - 1) != 0 &&
        memcmp(data, "POST ", sizeof("POST ") - 1) != 0 &&
        memcmp(data, "HEAD ", sizeof("HEAD ") - 1) != 0)
    {
        #ifdef DEBUG
            DEBUGP( PRINTK_LEVEL "%s: Error no GET/POST clause\n", __FUNCTION__ );
        #endif
	    return ret;	/* Pass it */
    }
    if (!(flags & (HTTP_HOST | HTTP_URL)))
    {
        #ifdef DEBUG
            DEBUGP( PRINTK_LEVEL "%s: Error nor HOST nor URL match\n", __FUNCTION__ );
        #endif
	    return ret;
    }

    if ( flags & HTTP_HOST )  /* it is always true because MATCH parameter parser adds HTTP__HOST when HTTP_URL is specified */ 
    {
        /* find the 'Host: ' value */
         found = find_pattern2(data, datalen, "Host: ", 
        	    sizeof("Host: ") - 1, '\r', &offset, &hostlen);
        #ifdef DEBUG
        if (found )
            DEBUGP( PRINTK_LEVEL "Host found at offset=%d, with hostlen=%d\n", offset, hostlen);
        #endif

        if (!found || !hostlen)
        	return ret;

        ret++;	/* Host found, increase the return value */
		hostlen = (hostlen < HOSTSIZE) ? hostlen : HOSTSIZE - 1;	/* 後面要放結尾的 0 */
        strncpy(info->host, data + offset, hostlen);
		 *(info->host + hostlen) = 0;		/* null-terminated */
        info->hostlen = hostlen;
        DEBUGP( PRINTK_LEVEL "HOST=%s, hostlen=%d\n", info->host, info->hostlen);
    }

    if (!(flags & HTTP_URL))
	return ret;

    /* find the ['GET ' | 'POST ' | 'HEAD'] parameter value, i.e find url */
    found = find_pattern2(data, datalen, "GET ",
	    sizeof("GET ") - 1, '\r', &offset, &pathlen);
    DEBUGP( PRINTK_LEVEL "HTTP GET found=%d\n", found);
    if (!found)
	found = find_pattern2(data, datalen, "POST ",
		sizeof("POST ") - 1, '\r', &offset, &pathlen);
    if (!found) 
        found = find_pattern2(data, datalen, "HEAD ", 
                sizeof("HEAD ") - 1, '\r', &offset, &pathlen);      
    DEBUGP( PRINTK_LEVEL "HTTP POST found=%d\n", found);

    if (!found || (pathlen -= (sizeof(" HTTP/x.x") - 1)) <= 0) /* ignore this field */
	   return ret;
    DEBUGP( PRINTK_LEVEL " pathlen - (sizeof(' HTTP/x.x') %d\n", pathlen - (sizeof(" HTTP/x.x") - 1));

    ret++;	/* GET/POST found, increase the return value */
    pathlen = ((pathlen + hostlen) < URLSIZE) ? pathlen : URLSIZE - 1 - hostlen;	/* 同上 */
	DEBUGP( PRINTK_LEVEL " Make url start from host hostlen %d\n", hostlen);
	strncpy(info->url, info->host, hostlen);
	
	
    strncpy(info->url + hostlen, data + offset, pathlen);
    *(info->url + hostlen + pathlen) = 0;	/* null-terminated */
	/* in a regular http reguest, host is after url */
    DEBUGP( PRINTK_LEVEL " Append Url  to host sits at address of %p, offset=%d from tcp payload to \n", data + offset, offset);
    info->urllen = hostlen + pathlen;
    DEBUGP( PRINTK_LEVEL "URL=%s, urllen=%d\n", info->url, info->urllen);

    return ret;
}

/* Linear string search based on memcmp() */
static char *search_linear (char *needle, char *haystack, int needle_len, int haystack_len) 
{
	char *k = haystack + (haystack_len-needle_len);
	char *t = haystack;
	
	DEBUGP( PRINTK_LEVEL "%s: haystack=%s, needle=%s\n", __FUNCTION__, t, needle);
	for(; t <= k; t++) {
		DEBUGP( PRINTK_LEVEL "%s: haystack=%s, needle=%s\n", __FUNCTION__, t, needle);
		if (strncasecmp(t, needle, needle_len) == 0) return t;
		//if ( memcmp(t, needle, needle_len) == 0 ) return t;
	}

	return NULL;
}

#define TOKEN   "<&nbsp;>" 

static bool xt_webstr_match(const struct sk_buff *skb,  struct xt_action_param *par)
{
	const struct xt_webstr_info *info = par->matchinfo;
	unsigned char *data;
	unsigned int datalen;
	struct tcphdr *tcph;
	char *wordlist = (char *)&info->string;
	int flags = 0;
	int found = 0;
	long int opt = 0;
	unsigned int thoff, hlen_tcp;
	httpinfo_t *hti;

	if (info->len < 1)
	    return 0;

	/* padavan-tw：原本 IPv4 自己用 ihl、IPv6 假設沒有延伸標頭來找 TCP 標頭，長度又用 skb->len（含非線性的部分），
	 * 但後面只在線性區裡找字串，封包不是線性時會讀到緩衝區外面；也沒排除分段、沒檢查 doff。
	 * 改用 ip_tables／ip6_tables 已經算好的傳輸層位移（par->thoff，IPv6 會跳過延伸標頭），只看線性區 */
	if (TW_PAR_FAMILY(par) == NFPROTO_IPV4) {
		if (ip_hdr(skb)->protocol != IPPROTO_TCP)
			return 0;
	}
#if IS_ENABLED(CONFIG_IPV6)
	else if (TW_PAR_FAMILY(par) != NFPROTO_IPV6)
		return 0;
#else
	else
		return 0;
#endif
	if (par->fragoff != 0)
		return 0;
	thoff = par->thoff;
	if (thoff + sizeof(struct tcphdr) > skb_headlen(skb))
		return 0;
	tcph = (struct tcphdr *)(skb->data + thoff);
	hlen_tcp = tcph->doff * 4;
	if (hlen_tcp < sizeof(struct tcphdr) || thoff + hlen_tcp > skb_headlen(skb))
		return 0;
	data = (unsigned char *)tcph + hlen_tcp;
	datalen = skb_headlen(skb) - thoff - hlen_tcp;

	DEBUGP( PRINTK_LEVEL "\n************************************************\n"
		"%s: type=%s\n", __FUNCTION__, (info->type == XT_WEBSTR_URL) 
		? "XT_WEBSTR_URL"  : (info->type == XT_WEBSTR_HOST) 
		? "XT_WEBSTR_HOST" : "XT_WEBSTR_CONTENT" );
	
	/* Determine the flags value for get_http_info(), and mangle packet 
	 * if needed. */
	switch(info->type)
	{
	    case XT_WEBSTR_URL:
		flags |= HTTP_URL;
       /* add both flags because we construct url from host name first, then url
       adds HTTP__HOST when HTTP_URL is specified */
	    case XT_WEBSTR_HOST:
		flags |= HTTP_HOST;
		break;

	    case XT_WEBSTR_CONTENT:
		opt = simple_strtol(wordlist, (char **)NULL, 10);
		DEBUGP( PRINTK_LEVEL "%s: string=%s, opt=%#lx\n", __FUNCTION__, wordlist, opt);

		if (opt & (BLK_JAVA | BLK_ACTIVE | BLK_PROXY))
		    flags |= HTTP_URL;
		if (opt & BLK_PROXY)
		    flags |= HTTP_HOST;
		if (opt & BLK_COOKIE)
		    mangle_http_header(HTTP_COOKIE, data, datalen);
		break;

	    default:
		printk( KERN_ERR "%s: Sorry! Cannot find  match type.\n", __FILE__);
		return 0;
	}

	/* Get the http header info */

    DEBUGP( PRINTK_LEVEL "%s:, skb->len=%d, datalen=%d seq=%u\n", __FUNCTION__,skb->len, datalen, ntohl(tcph->seq));
	local_bh_disable();
	hti = this_cpu_ptr(&htinfo_pcpu);
	if (get_http_info(flags, hti, data, datalen) < 1) {
	    local_bh_enable();
	    return 0;
	}

	/* Check if the http header content contains the forbidden keyword */
	if (info->type == XT_WEBSTR_HOST || info->type == XT_WEBSTR_URL) {
	    int nlen = 0, hlen = 0;
	    char needle[WORDSIZE], *haystack = NULL;
	    char *next;
	    char *chtemp;

	    if (info->type == XT_WEBSTR_HOST) {
		haystack = hti->host;
		hlen = hti->hostlen;
	    }
	    else {
		haystack = hti->url;
		hlen = hti->urllen;
	    }
	    split(needle, wordlist, next, TOKEN) {
	        /* Don't include '://' as part of the word being searched for */
	        chtemp = strstr(needle, "://");
	        if (NULL != chtemp)
	            memmove(needle, chtemp + 3, strlen(chtemp + 3) + 1);	/* 來源目的重疊，不能用 strcpy */
		nlen = strlen(needle);
		DEBUGP( PRINTK_LEVEL "keyword=%s, nlen=%d, hlen=%d\n", needle, nlen, hlen);
		if (!nlen || !hlen || nlen > hlen) continue;
		if (search_linear(needle, haystack, nlen, hlen) != NULL) {
		    found = 1;
		    break;
		}
	    }
	}
	else {		/* XT_WEBSTR_CONTENT */
	    int vicelen;

	    /* 下面拿 url 結尾比副檔名，先確認 url 夠長，不然會讀到 url 前面 */

	    if (opt & BLK_JAVA) {
		vicelen = sizeof(".js") - 1;
		if (hti->urllen >= vicelen && strncasecmp(hti->url + hti->urllen - vicelen, ".js", vicelen) == 0) {
		    DEBUGP( PRINTK_LEVEL "%s: MATCH....java\n", __FUNCTION__);
		    found = 1;
		    goto match_ret;
		}
		vicelen = sizeof(".class") - 1;
		if (hti->urllen >= vicelen && strncasecmp(hti->url + hti->urllen - vicelen, ".class", vicelen) == 0) {
		    DEBUGP( PRINTK_LEVEL "%s: MATCH....java\n", __FUNCTION__);
		    found = 1;
		    goto match_ret;
		}
	    }
	    if (opt & BLK_ACTIVE){
		vicelen = sizeof(".ocx") - 1;
		if (hti->urllen >= vicelen && strncasecmp(hti->url + hti->urllen - vicelen, ".ocx", vicelen) == 0) {
		    DEBUGP( PRINTK_LEVEL "%s: MATCH....activex\n", __FUNCTION__);
		    found = 1;
		    goto match_ret;
		}
		vicelen = sizeof(".cab") - 1;
		if (hti->urllen >= vicelen && strncasecmp(hti->url + hti->urllen - vicelen, ".cab", vicelen) == 0) {
		    DEBUGP( PRINTK_LEVEL "%s: MATCH....activex\n", __FUNCTION__);
		    found = 1;
		    goto match_ret;
		}
	    }
	    if (opt & BLK_PROXY){
		if (strncasecmp(hti->url + hti->hostlen, "http://", sizeof("http://") - 1) == 0) {
		    DEBUGP( PRINTK_LEVEL "%s: MATCH....proxy\n", __FUNCTION__);
		    found = 1;
		    goto match_ret;
		}
	    }
	}

match_ret:
	local_bh_enable();
	DEBUGP( PRINTK_LEVEL "%s: Verdict =======> %s \n",__FUNCTION__
		, found ? "MATCH FOUND" : "MATCH NOT FOUND");

	return (found ^ info->invert);
}


static struct xt_match webstr_match[] __read_mostly = {
	{
		.name		= "webstr",
		.family		= NFPROTO_IPV4,
		.match		= xt_webstr_match,
		.matchsize      = sizeof(struct xt_webstr_info),
		.me		= THIS_MODULE,
	},
#if IS_ENABLED(CONFIG_IPV6)
	{
		.name		= "webstr",
		.family		= NFPROTO_IPV6,
		.match		= xt_webstr_match,
		.matchsize      = sizeof(struct xt_webstr_info),
		.me		= THIS_MODULE,
	}
#endif
};


static int __init xt_webstr_init(void)
{
	return xt_register_matches(webstr_match, ARRAY_SIZE(webstr_match));
}

static void __exit xt_webstr_fini(void)
{
	xt_unregister_matches(webstr_match, ARRAY_SIZE(webstr_match));
}

module_init(xt_webstr_init);
module_exit(xt_webstr_fini);
