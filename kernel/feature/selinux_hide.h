// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: 2026, 2027 \x
/*
 * This file is a downstream extension and NOT affiliated, endorsed by,
 * or maintained by the official KernelSU developers.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 */

// selinux_hide's list, hand-rolled hazard pointers via C11 atomics
// ref: https://gcc.gnu.org/onlinedocs/gcc/_005f_005fatomic-Builtins.html

#ifndef __KSU_H_SELINUX_HIDE
#define __KSU_H_SELINUX_HIDE

void ksu_selinux_hide_init();
void ksu_selinux_hide_exit();

static int sepol_expected_argc(u32 cmd);

// O(1) open-addressed 128-bit fingerprint table, managed by bx's hazptr
struct sh_slot {
	u64 h1;
	u64 h2;
};

struct ksu_hide_buf {
	u32 mask;
	u32 count;
	u32 max_probe;
	u32 _pad;
	struct sh_slot slots[];
} __attribute__((aligned(sizeof(size_t))));

// hidden types (single type fingerprint)
static struct ksu_hide_buf *ksu_hide_type_list __read_mostly = nullptr;

// hidden rules ((src, tgt) pair fingerprint)
static struct ksu_hide_buf *ksu_hide_rule_list __read_mostly = nullptr;

static DEFINE_MUTEX(selinux_hide_list_mutex);

static DEFINE_PER_CPU(struct ksu_hide_buf *, ksu_selinux_hide_hazptr_slot);

static void sh_init_hazptr_slot(void)
{
	unsigned int cpu;
	for_each_possible_cpu(cpu) {
		struct ksu_hide_buf **slot = per_cpu_ptr(&ksu_selinux_hide_hazptr_slot, cpu);
		pr_info("selinux_hide: hazptr_slot: 0x%lx cpu: %u \n", (uintptr_t)slot, cpu );
		*slot = nullptr;
	}
}

// NOTE: can ret null on uninitialized state
static struct ksu_hide_buf *sh_get_buf(struct ksu_hide_buf **buf_p)
{
	// reader has to pin its own slot
	preempt_disable();
	struct ksu_hide_buf **slot = this_cpu_ptr(&ksu_selinux_hide_hazptr_slot);
	struct ksu_hide_buf *buf;

check_buf:
	buf = __atomic_load_n(buf_p, __ATOMIC_ACQUIRE);
	__atomic_store_n(slot, buf, __ATOMIC_RELEASE);

	/**
	 * yeah it has to be acquire here
	 * 1. check contents of buf_p (acq)
	 * 2. publish hazard on slot (rel)
	 * 3. full memory barrier as per hazptr_acquire.
	 * 4. check if buf_p still contains buf (acq)
	 * ref: https://lore.kernel.org/lkml/f63560c3-e1bc-4c66-a72d-307ff386fe77@paulmck-laptop/
	 */
	smp_mb(); // __atomic_thread_fence(__ATOMIC_SEQ_CST);
	if (buf != __atomic_load_n(buf_p, __ATOMIC_ACQUIRE))
		goto check_buf;

	return buf;
}

static void sh_put_buf(struct ksu_hide_buf **unused)
{
	struct ksu_hide_buf **slot = this_cpu_ptr(&ksu_selinux_hide_hazptr_slot);
	__atomic_store_n(slot, nullptr, __ATOMIC_RELEASE);
	
	preempt_enable();
}

static void sh_hazptr_free(struct ksu_hide_buf *old_ptr)
{
	if (!old_ptr)
		return;

	smp_mb();

	// acquire it on ALL cpus!
	// only free it once ALL slots say that their slot no longer contains old ptr
	// if a reader sleeps while owning a hazard slot, your phone is now a hand warmer.
	unsigned int cpu;
	for_each_possible_cpu(cpu) {
		struct ksu_hide_buf **slot = per_cpu_ptr(&ksu_selinux_hide_hazptr_slot, cpu);
		while (__atomic_load_n(slot, __ATOMIC_ACQUIRE) == old_ptr)
			cpu_relax();
	}

	kfree(old_ptr);
}

static __always_inline u64 sh_mix64(u64 x)
{
	x ^= x >> 30;
	x *= 0xbf58476d1ce4e5b9ULL;
	x ^= x >> 27;
	x *= 0x94d049bb133111ebULL;
	return x ^ (x >> 31);
}

static __always_inline struct sh_slot sh_hash_str(const char *s, size_t len)
{
	u64 h1 = 0xcbf29ce484222325ULL;
	u64 h2 = 5381ULL;

	for (size_t i = 0; i < len; i++) {
		u8 b = (u8)s[i];
		h1 = (h1 ^ b) * 0x100000001b3ULL;
		h2 = ((h2 << 5) + h2) ^ b;
	}
	struct sh_slot r = {
		.h1 = sh_mix64(h1 ^ (u64)len) | 1ULL,
		.h2 = sh_mix64(h2 ^ ((u64)len << 32)),
	};
	return r;
}

static __always_inline struct sh_slot sh_hash_pair(const char *s1, size_t l1,
						  const char *s2, size_t l2)
{
	u64 h1 = 0xcbf29ce484222325ULL;
	u64 h2 = 5381ULL;

	for (size_t i = 0; i < l1; i++) {
		u8 b = (u8)s1[i];
		h1 = (h1 ^ b) * 0x100000001b3ULL;
		h2 = ((h2 << 5) + h2) ^ b;
	}
	h1 = (h1 ^ 0xffULL) * 0x100000001b3ULL;
	h2 = ((h2 << 5) + h2) ^ 0xffULL;
	for (size_t i = 0; i < l2; i++) {
		u8 b = (u8)s2[i];
		h1 = (h1 ^ b) * 0x100000001b3ULL;
		h2 = ((h2 << 5) + h2) ^ b;
	}
	struct sh_slot r = {
		.h1 = sh_mix64(h1 ^ (u64)l1 ^ ((u64)l2 << 32)) | 1ULL,
		.h2 = sh_mix64(h2 ^ (u64)l2 ^ ((u64)l1 << 32)),
	};
	return r;
}

static void sh_table_insert(struct ksu_hide_buf **g_buf, struct sh_slot key)
{
	struct ksu_hide_buf *old = *g_buf;
	u32 old_cap = old ? (old->mask + 1u) : 0u;
	u32 old_cnt = old ? old->count : 0u;

	if (old) {
		u32 base = (u32)key.h1 & old->mask;
		for (u32 d = 0; d <= old->max_probe; d++) {
			struct sh_slot s = old->slots[(base + d) & old->mask];
			if (s.h1 == key.h1 && s.h2 == key.h2)
				return;
		}
	}

	u32 new_cap = old_cap ? old_cap : 16u;
	while ((old_cnt + 1u) * 4u > new_cap) {
		if (unlikely(new_cap >= (1u << 16)))
			return;
		new_cap <<= 1;
	}

	struct ksu_hide_buf *nb = kzalloc(sizeof(*nb) + (size_t)new_cap * sizeof(struct sh_slot),
					  GFP_KERNEL | __GFP_NOFAIL);
	nb->mask = new_cap - 1u;
	nb->count = 0;
	nb->max_probe = 0;

	if (old) {
		for (u32 i = 0; i < old_cap; i++) {
			struct sh_slot s = old->slots[i];
			if (!s.h1)
				continue;
			u32 pos = (u32)s.h1 & nb->mask;
			u32 d = 0;
			while (nb->slots[(pos + d) & nb->mask].h1)
				d++;
			nb->slots[(pos + d) & nb->mask] = s;
			if (d > nb->max_probe)
				nb->max_probe = d;
			nb->count++;
		}
	}

	{
		u32 pos = (u32)key.h1 & nb->mask;
		u32 d = 0;
		while (nb->slots[(pos + d) & nb->mask].h1)
			d++;
		nb->slots[(pos + d) & nb->mask] = key;
		if (d > nb->max_probe)
			nb->max_probe = d;
		nb->count++;
	}

	struct ksu_hide_buf *old_ptr = __atomic_exchange_n(g_buf, nb, __ATOMIC_ACQ_REL);
	sh_hazptr_free(old_ptr);
}

static __always_inline bool sh_table_lookup(const struct ksu_hide_buf *buf, struct sh_slot key)
{
	u32 mask = buf->mask;
	u32 base = (u32)key.h1 & mask;
	u32 max_d = buf->max_probe;
	u32 hit = 0;

	for (u32 d = 0; d <= max_d; d++) {
		const struct sh_slot *s = &buf->slots[(base + d) & mask];
		u64 eq = (s->h1 ^ key.h1) | (s->h2 ^ key.h2);
		hit |= (u32)(eq == 0);
	}
	return hit != 0;
}

static void ksu_add_shit_to_list(u32 cmd, const char *args[])
{
	if (!args || !args[0])
		return;

	lock_guard(mutex, &selinux_hide_list_mutex);

	int argc = sepol_expected_argc(cmd);

	if (cmd == KSU_SEPOLICY_CMD_TYPE || cmd == KSU_SEPOLICY_CMD_TYPE_ATTR || cmd == KSU_SEPOLICY_CMD_TYPE_STATE || cmd == KSU_SEPOLICY_CMD_ATTR) {
		const char *name = args[0];
		size_t nlen = strlen(name);
		if (!nlen)
			return;

		sh_table_insert(&ksu_hide_type_list, sh_hash_str(name, nlen));
		pr_debug("selinux_hide: tracking type: :%s:\n", name);
	} else if (argc >= 2) {
		if (!args[1])
			return;

		const char *src = args[0];
		const char *tgt = args[1];
		size_t slen = strlen(src);
		size_t tlen = strlen(tgt);
		if (!slen || !tlen)
			return;

		sh_table_insert(&ksu_hide_rule_list, sh_hash_pair(src, slen, tgt, tlen));
		pr_debug("selinux_hide: tracking rule: :%s: :%s:\n", src, tgt);
	}
}

/* Extract the SELinux type span (between 2nd and 3rd ':') of one token.
 * Stops at '\0', whitespace, or max_len so long MLS suffixes are never scanned. */
static __always_inline char *sh_find_type_span(char *s, size_t max_len,
					       char **t_out, size_t *tlen_out)
{
	char *p = s;
	char *end_all = s + max_len;
	char *t = nullptr;
	size_t colons = 0;

	*t_out = nullptr;
	*tlen_out = 0;

	while (p < end_all) {
		char c = *p;
		if (!c || c == ' ' || c == '\t' || c == '\n' || c == '\r')
			break;
		if (c == ':') {
			colons++;
			if (colons == 2) {
				t = p + 1;
			} else if (colons == 3) {
				*t_out = t;
				*tlen_out = (size_t)(p - t);
				return p;
			}
		}
		p++;
	}

	if (colons == 2 && t) {
		*t_out = t;
		*tlen_out = (size_t)(p - t);
	}
	return p;
}

struct sh_seq_slot {
	u32 v;
} ____cacheline_aligned_in_smp;

static struct sh_seq_slot sh_mutate_seq[16];

static __always_inline void sh_mutate_type_span(char *t, size_t tlen, bool hit)
{
	static const char tbl[] = "@#$%ahpw";
	if (unlikely(!t || !tlen))
		return;

	u32 slot = task_cpu(current) & 15u;
	u32 seq = READ_ONCE(sh_mutate_seq[slot].v);
	WRITE_ONCE(sh_mutate_seq[slot].v, seq + (u32)hit);
	u32 idx = seq & 3u;
	u8 m = (u8)(0u - (u32)hit);

	char *p1 = t + tlen - 1;
	char *p0 = (tlen >= 3) ? (p1 - 1) : p1;
	u8 c0 = (u8)*p0;
	u8 c1 = (u8)*p1;
	u8 r0 = (u8)((tlen >= 3) ? tbl[4u + idx] : tbl[idx]);
	u8 r1 = (u8)tbl[idx];

	WRITE_ONCE(*p0, (char)((c0 & (u8)~m) | (r0 & m)));
	WRITE_ONCE(*p1, (char)((c1 & (u8)~m) | (r1 & m)));
}

static __always_inline bool ksu_check_context_spans(char *str, size_t limit_in,
						    const bool types_only,
						    char **t1_out, size_t *t1_len_out,
						    char **t2_out, size_t *t2_len_out,
						    bool *hit1_out, bool *hit2_out)
{
	char *t1 = nullptr, *t2 = nullptr;
	size_t t1_len = 0, t2_len = 0;
	bool hit1 = false, hit2 = false;

	*t1_out = nullptr;
	*t1_len_out = 0;
	*t2_out = nullptr;
	*t2_len_out = 0;
	*hit1_out = false;
	*hit2_out = false;

	__builtin_prefetch(ksu_hide_type_list);
	__builtin_prefetch(ksu_hide_rule_list);
	barrier();


	if (unlikely(!str || !limit_in))
		return false;

	char *end_all = str + limit_in;
	char *p1 = sh_find_type_span(str, limit_in, &t1, &t1_len);

	if (!types_only) {
		char *p2 = p1;
		while (p2 < end_all && *p2 && *p2 != ' ' && *p2 != '\t' && *p2 != '\n' && *p2 != '\r')
			p2++;
		while (p2 < end_all && (*p2 == ' ' || *p2 == '\t' || *p2 == '\n' || *p2 == '\r'))
			p2++;
		if (p2 < end_all && *p2)
			sh_find_type_span(p2, (size_t)(end_all - p2), &t2, &t2_len);
	}

	if (!t1_len && !t2_len)
		return false;

	if (t1_len || (!types_only && t2_len)) {
		struct ksu_hide_buf *type_buf __cleanup(sh_put_buf) = sh_get_buf(&ksu_hide_type_list);
		if (likely(type_buf)) {
			if (t1_len)
				hit1 = sh_table_lookup(type_buf, sh_hash_str(t1, t1_len));
			if (!types_only && t2_len)
				hit2 = sh_table_lookup(type_buf, sh_hash_str(t2, t2_len));
		}
	}

	if (!types_only && t1_len && t2_len) {
		struct ksu_hide_buf *rule_buf __cleanup(sh_put_buf) = sh_get_buf(&ksu_hide_rule_list);
		if (likely(rule_buf)) {
			if (sh_table_lookup(rule_buf, sh_hash_pair(t1, t1_len, t2, t2_len)))
				hit2 = true;
		}
	}

	*t1_out = t1;
	*t1_len_out = t1_len;
	*t2_out = t2;
	*t2_len_out = t2_len;
	*hit1_out = hit1;
	*hit2_out = hit2;
	return hit1 || hit2;
}

static __always_inline bool ksu_hide_context_inplace(char *str, size_t limit_in, const bool types_only)
{
	char *t1, *t2;
	size_t t1_len, t2_len;
	bool hit1, hit2;

	bool any = ksu_check_context_spans(str, limit_in, types_only,
					   &t1, &t1_len, &t2, &t2_len, &hit1, &hit2);
	if (t1_len)
		sh_mutate_type_span(t1, t1_len, hit1);
	if (!types_only && t2_len)
		sh_mutate_type_span(t2, t2_len, hit2);
	return any;
}

static __always_inline bool ksu_should_destroy_context(const char *str, size_t limit_in, const bool types_only)
{
	char *t1, *t2;
	size_t t1_len, t2_len;
	bool hit1, hit2;

	return ksu_check_context_spans((char *)str, limit_in, types_only,
				       &t1, &t1_len, &t2, &t2_len, &hit1, &hit2);
}

static __always_inline void replace_after_second_colon(char *str, size_t bound)
{
	if (!str)
		return;

	const char *first = memchr(str, ':', bound);
	if (!first)
		return;

	char *second = memchr(first + 1, ':', bound - (first + 1 - str));
	if (!second || !second[1] || !second[2])
		return;

	if (second[2] != second[1])
		second[2] = second[1];
	else
		second[2] = second[1] = (second[1] != 'j') ? 'j' : 'k';
}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpragmas"
#pragma GCC diagnostic ignored "-Walloca"
static noinline void do_useless_alloc(size_t sz)
{
	char random[4];
	get_random_bytes((void *)&random, 4);

	uint8_t *s = (uint8_t *)&random;
	int n = ((s[0] ?: 64) + (s[1] ?: 32) + (s[2] ?: 16) + (s[3] ?: 8)) / 2;
	char *stack = __builtin_alloca(n);

	if (sz > 256)
		sz = 256;

	char *heap = kmalloc(sz * 4 + n, GFP_KERNEL);
	memset_explicit(stack, s[1], n);
	if (!heap)
		return;
	memset_explicit(heap, s[0], sz * 4 + n);
	kfree(heap);
}
#pragma GCC diagnostic pop

#endif
