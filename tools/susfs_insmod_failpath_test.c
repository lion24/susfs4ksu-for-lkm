// SPDX-License-Identifier: GPL-2.0
/*
 * Host-side driver for the susfs_insmod post-refusal failure path (run 6).
 *
 * On the device, after `init_module` refused the module with -EOPNOTSUPP the
 * tool printed "init_module failed: errno 95" and then died with SIGSEGV
 * somewhere in kmsg_read_new()/kmsg_report()/kmsg_required_vermagic() - before
 * its own "no version magic" line could print.  This driver includes the loader
 * with SUSFS_INSMOD_HOSTTEST (no _start), stubs sys6, and
 *   1. replays the refusal with the run-6 shape: init_module returns -95,
 *      no vermagic complaint anywhere in the kernel log,
 *   2. feeds /dev/kmsg reads so the kmsg path sees records, not just EOF.
 * It passes if the whole path completes and the tool exits with errno 95
 * (exit code captured through the exit stub) - i.e. the crash is gone and the
 * new failure-path markers all appear.
 *
 * Build and run:
 *   cc -O1 -o /tmp/insmod_failpath_test tools/susfs_insmod_failpath_test.c
 *   /tmp/insmod_failpath_test path/to/module.ko
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

#define SUSFS_INSMOD_HOSTTEST 1
#include "susfs_insmod.c"

/* Canned /dev/kmsg: the records most likely pending right after the run-6
 * refusal - the module's own lines again, and no "version magic" anywhere. */
static const char *kmsg_fake =
	"6,4839416,34055177830,-,caller=T18189;susfs_guard_lkm: supercall init failed -95, refusing to load\n"
	"6,4839417,34055177833,-,caller=T18189;susfs_guard_lkm: open_redirect: hooks removed\n"
	"6,4839418,34055177835,-,caller=T18189;susfs_guard_lkm: lsm_hook: exit\n"
	"7,4839421,34055177844,-;Freeing unused kernel memory: 1M freed\n";

#define KMSG_FD 91	/* what the stub answers SYS_read on, for /dev/kmsg */
#define MOD_FD  90	/* ...and for the module file */
#define KSYM_FD 89	/* ...and for /proc/kallsyms */

static u64  kmsg_pos;
static u64  ksym_pos;
static u64  mod_pos;

/* A canned /proc/kallsyms: covers a real address, a zero (unprivileged-shape)
 * record, and a " [module]" record so the tool's filter sees all three. */
static const char *ksym_fake =
	"0000000000000000 A kallsyms_addresses\n"
	"ffffffc008010000 T invoke_syscall\n"
	"ffffffc0081210dc T __arm64_sys_reboot\n"
	"ffffffc008ab3b40 t selinux_inode_getattr\n"
	"ffffffc003509000 t ksu_install_fd_tw_func [kernelsu]\n"
	"0000000000000000 a kallsyms_weighted_accounts\n";

/* Optional: the records the device actually served (an argv[2] file, e.g. the
 * tail of a run's kmsg dump).  When set, this is what /dev/kmsg reads serve,
 * so the kmsg path runs against real kernel data instead of the canned fake. */
static char *kmsg_file_buf;
static u64   kmsg_file_len;
static FILE *mod_file;
static char mod_path[512];
static int  exit_code = -1;
static jmp_buf exit_jmp;

static long mod_seek(long off, int whence)
{
	long base;

	fseek(mod_file, 0, whence == SEEK_END ? SEEK_END : SEEK_SET);
	base = (long)ftell(mod_file);
	fseek(mod_file, base, SEEK_SET);
	if (whence == SEEK_SET) {
		fseek(mod_file, off, SEEK_SET);
	} else if (whence == SEEK_END) {
		return base;
	} else {
		fseek(mod_file, base + off, SEEK_SET);
	}
	return (long)ftell(mod_file);
}

sysarg sys6(sysarg n, sysarg a, sysarg b, sysarg c, sysarg d, sysarg e, sysarg f)
{
	(void)e; (void)d; (void)f;

	switch (n) {
	case SYS_write:
		fwrite((void *)b, 1, (size_t)c, stderr);
		return c;

	case SYS_read:
		if (a == KMSG_FD) {
			const char *src;
			u64 left;

			if (kmsg_file_buf) {
				src = kmsg_file_buf;
				left = kmsg_file_len - kmsg_pos;
			} else {
				src = kmsg_fake;
				left = strlen(kmsg_fake) - kmsg_pos;
			}
			{
				u64 want = (u64)c;

				if (want > left)
					want = left;
				if (want) {
					memcpy((void *)b, src + kmsg_pos, want);
					kmsg_pos += want;
				}
				return (sysarg)want;
			}
		}
		if (a == MOD_FD && mod_file) {
			u64 want = (u64)c;

			return (sysarg)fread((void *)b, 1, (size_t)want, mod_file);
		}
		if (a == KSYM_FD) {
			u64 left = strlen(ksym_fake) - ksym_pos;
			u64 want = (u64)c;

			if (want > left)
				want = left;
			if (want) {
				memcpy((void *)b, ksym_fake + ksym_pos, want);
				ksym_pos += want;
			}
			return (sysarg)want;
		}
		return -1;

	case SYS_openat:
		if (strstr((const char *)b, "kptr_restrict"))
			return -13;
		if (strcmp((const char *)b, "/dev/kmsg") == 0) {
			kmsg_pos = 0;
			return KMSG_FD;
		}
		if (strcmp((const char *)b, "/proc/kmsg") == 0)
			return -2;
		if (strcmp((const char *)b, "/proc/kallsyms") == 0) {
			ksym_pos = 0;
			return KSYM_FD;
		}
		mod_file = fopen((const char *)b, "rb");
		if (!mod_file)
			return -2;
		snprintf(mod_path, sizeof(mod_path), "%s", (const char *)b);
		return MOD_FD;

	case SYS_close:
		return 0;
	case SYS_lseek:
		if (a == KMSG_FD)
			return 0;
		return (sysarg)mod_seek((long)b, (int)c);
	case SYS_mmap:
		{
			u64 want = (u64)b;
			char *p = malloc((size_t)want);
			FILE *mf;

			if (!p)
				return -12;
			mf = fopen(mod_path, "rb");
			if (mf) {
				fread(p, 1, (size_t)want, mf);
				fclose(mf);
			}
			return (sysarg)(uintptr_t)p;
		}
	case SYS_init_module:
		return -95;
	case SYS_exit:
		exit_code = (int)a;
		fprintf(stderr, "[stub] exit(%ld)\n", (long)a);
		longjmp(exit_jmp, 1);

	default:
		fprintf(stderr, "[stub] syscall %ld (a=%ld) unhandled\n", (long)n, (long)a);
		return -38;
	}
}

int main(int argc, char **argv)
{
	char *tool_argv[2];

	if (argc < 2) {
		fprintf(stderr, "usage: %s module.ko [kmsg-corpus.txt]\n", argv[0]);
		return 2;
	}
	if (argc > 2) {
		FILE *f = fopen(argv[2], "rb");
		long sz;

		if (!f) {
			fprintf(stderr, "cannot read kmsg corpus %s\n", argv[2]);
			return 2;
		}
		fseek(f, 0, SEEK_END);
		sz = ftell(f);
		rewind(f);
		kmsg_file_buf = malloc((size_t)sz + 1);
		if (!kmsg_file_buf)
			return 2;
		kmsg_file_len = fread(kmsg_file_buf, 1, (size_t)sz, f);
		fclose(f);
		kmsg_file_buf[kmsg_file_len] = 0;
	}
	/* insmod_main's argv must stay (prog, module); the corpus is harness-side. */
	tool_argv[0] = argv[0];
	tool_argv[1] = argv[1];
	if (setjmp(exit_jmp)) {
		printf("exit_code=%d (95 means the refusal path completed)\n",
		       exit_code);
		return exit_code == 95 ? 0 : 1;
	}
	insmod_main(2, tool_argv);
	printf("insmod_main returned without exit (code still %d)\n", exit_code);
	return 1;
}
