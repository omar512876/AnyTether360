// SPDX-License-Identifier: GPL-3.0-or-later
#include "plugin_shim.h"
#include "../../plugin/src/netstack_core.h"

void *memcpy(void *dst, const void *src, uint32_t n)
{ uint8_t *d = dst; const uint8_t *s = src; while (n--) *d++ = *s++; return dst; }
void *memset(void *dst, int c, uint32_t n)
{ uint8_t *d = dst; while (n--) *d++ = (uint8_t)c; return dst; }
void *memmove(void *dst, const void *src, uint32_t n)
{ uint8_t *d=dst; const uint8_t *s=src; if (d<s) { while(n--) *d++=*s++; } else { d+=n; s+=n; while(n--) *--d=*--s; } return dst; }
int memcmp(const void *a, const void *b, uint32_t n)
{ const uint8_t *x = a, *y = b; while (n--) { if (*x != *y) return *x - *y; x++; y++; } return 0; }
uint32_t strlen(const char *s) { uint32_t n = 0; while (s[n]) n++; return n; }
int strcmp(const char *a, const char *b)
{ while (*a && *a == *b) { a++; b++; } return (uint8_t)*a - (uint8_t)*b; }
int strncmp(const char *a, const char *b, uint32_t n)
{ while (n && *a && *a == *b) { a++; b++; n--; } return n ? (uint8_t)*a - (uint8_t)*b : 0; }
char *strchr(const char *s, int c)
{ for (;; s++) { if (*s == (char)c) return (char *)s; if (!*s) return 0; } }
int aw_snprintf(char *buf, uint32_t size, const char *fmt, ...)
{
	va_list ap; va_start(ap, fmt);
	int r = _vsnprintf(buf, size, fmt, ap);
	va_end(ap);
	if (size) buf[size - 1] = '\0';
	return r;
}

static const char *const aw_dirs[] = {
	"\\Device\\Harddisk0\\Partition1\\Apps\\AnyTether360\\",
	"\\Device\\Harddisk0\\Partition1\\",
	"\\Device\\Mass0\\Apps\\AnyTether360\\",
	"\\Device\\Mass0\\",
	"\\Device\\Mass1\\Apps\\AnyTether360\\",
	"\\Device\\Mass1\\",
};
#define AW_NDIRS 6
static bool aw_open_dir_disp(uint32_t i, const char *name, bool write,
	uint32_t disposition, HANDLE *out)
{
	char path[160];
	aw_snprintf(path, sizeof path, "%s%s", aw_dirs[i], name);
	ANSI_STRING as = { (uint16_t)strlen(path), (uint16_t)strlen(path), path };
	OBJECT_ATTRIBUTES oa = { 0, &as, 0 };
	IO_STATUS_BLOCK io = { 0, 0 };
	NTSTATUS st = NtCreateFile(out,
		(write ? GENERIC_WRITE : GENERIC_READ) | SYNCHRONIZE, &oa, &io, 0,
		FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | 0x00000004u /*SHARE_DELETE*/,
		disposition, FILE_SYNCHRONOUS_IO_NONALERT);
	return NT_SUCCESS(st);
}
static bool aw_open_dir(uint32_t i, const char *name, bool write, HANDLE *out)
{
	return aw_open_dir_disp(i, name, write,
		write ? FILE_OVERWRITE_IF : FILE_OPEN, out);
}
/* v49 home dir (see plugin_shim.h): index into aw_dirs, default 0 =
 * Hdd1 Apps\AnyTether360 (the canonical install folder). */
static uint32_t aw_home_dir;
void aw_set_home_dir(uint32_t write_all_mask)
{
	for (uint32_t i = 0; i < AW_NDIRS; i++)
		if (write_all_mask & (1u << i)) { aw_home_dir = i; return; }
}
uint32_t aw_home_dir_mask(void) { return 1u << aw_home_dir; }
bool aw_write_file_home_once(const char *name, const void *buf, uint32_t len)
{
	HANDLE f;
	if (!aw_open_dir(aw_home_dir, name, true, &f)) return false;
	/* Chunked: bulk dumps (hud/xam images) exceed one
	 * NtWriteFile comfortably; sync file pointer advances. */
	uint32_t done = 0;
	NTSTATUS st = 0;
	while (done < len) {
		IO_STATUS_BLOCK io = { 0, 0 };
		uint32_t chunk = len - done;
		if (chunk > 65536u) chunk = 65536u;
		st = NtWriteFile(f, 0, 0, 0, &io,
				 (const uint8_t *)buf + done, chunk, 0);
		if (!NT_SUCCESS(st) || !io.information) break;
		done += (uint32_t)io.information;
	}
	IO_STATUS_BLOCK io = { 0, 0 };
	NtFlushBuffersFile(f, &io);
	NtClose(f);
	return NT_SUCCESS(st) && done == len;
}
bool aw_write_file_home(const char *name, const void *buf, uint32_t len)
{
	/* Retry the home dir only (drive may still be mounting at early
	 * boot); never fall back to another dir for guard files. */
	for (uint32_t attempt = 0; attempt < 10; attempt++) {
		if (aw_write_file_home_once(name, buf, len)) return true;
		if (attempt < 9) {
			int64_t d = -5000000LL; /* 500 ms */
			KeDelayExecutionThread(0, 0, &d);
		}
	}
	return false;
}
bool aw_file_exists_home(const char *name)
{
	HANDLE f;
	if (!aw_open_dir(aw_home_dir, name, false, &f)) return false;
	NtClose(f);
	return true;
}
uint32_t aw_read_file_home(const char *name, void *buf, uint32_t cap)
{
	HANDLE f;
	if (!aw_open_dir(aw_home_dir, name, false, &f)) return 0;
	uint32_t total = 0;
	while (total < cap) {
		IO_STATUS_BLOCK io = { 0, 0 };
		NTSTATUS st = NtReadFile(f, 0, 0, 0, &io,
					 (uint8_t *)buf + total,
					 cap - total, 0);
		if (!NT_SUCCESS(st) || !io.information) break;
		total += io.information;
	}
	NtClose(f);
	return total;
}
uint32_t aw_dir_count(void) { return AW_NDIRS; }
bool aw_read_file_dir(uint32_t dir_index, const char *name, void *buf,
                      uint32_t cap, uint32_t *len_out)
{
    if (len_out) *len_out = 0;
    if (dir_index >= AW_NDIRS) return false;
    HANDLE f;
    if (!aw_open_dir(dir_index, name, false, &f)) return false;
    uint32_t total = 0;
    while (total < cap) {
        IO_STATUS_BLOCK io = { 0, 0 };
        NTSTATUS st = NtReadFile(f, 0, 0, 0, &io,
                                 (uint8_t *)buf + total, cap - total, 0);
        if (!NT_SUCCESS(st) || !io.information) break;
        total += io.information;
    }
    NtClose(f);
    if (len_out) *len_out = total;
    return true;
}
/* Overwrite only copies that already exist (FILE_OPEN, never creates
 * in a new dir); returns mask of dirs successfully rewritten. */
uint32_t aw_write_file_existing(const char *name, const void *buf,
                                uint32_t len)
{
    uint32_t mask = 0;
    for (uint32_t i = 0; i < AW_NDIRS; i++) {
        HANDLE f;
        if (!aw_open_dir_disp(i, name, true, FILE_OPEN, &f)) continue;
        IO_STATUS_BLOCK io = { 0, 0 };
        NTSTATUS st = NtWriteFile(f, 0, 0, 0, &io, buf, len, 0);
        if (NT_SUCCESS(st)) {
            FILE_END_OF_FILE_INFORMATION eof;
            eof.end_of_file = len;
            NtSetInformationFile(f, &io, &eof, sizeof eof,
                                 FILE_END_OF_FILE_INFORMATION_CLASS);
            NtFlushBuffersFile(f, &io);
            mask |= 1u << i;
        }
        NtClose(f);
    }
    return mask;
}
static bool aw_open(const char *name, bool write, HANDLE *out)
{
	for (uint32_t i = 0; i < AW_NDIRS; i++)
		if (aw_open_dir(i, name, write, out)) return true;
	return false;
}
// Write to EVERY plausible location; returns bitmask of dirs that worked.
// Diagnostic markers must land somewhere even if one drive is not mounted
// yet or the Apps folder does not exist.
uint32_t aw_write_all(const char *name, const void *buf, uint32_t len)
{
	uint32_t mask = 0;
	for (uint32_t i = 0; i < AW_NDIRS; i++) {
		HANDLE f;
		if (!aw_open_dir(i, name, true, &f)) continue;
		IO_STATUS_BLOCK io = { 0, 0 };
		NTSTATUS st = NtWriteFile(f, 0, 0, 0, &io, buf, len, 0);
		NtFlushBuffersFile(f, &io);
		NtClose(f);
		if (NT_SUCCESS(st)) mask |= 1u << i;
	}
	return mask;
}
uint32_t aw_read_file(const char *name, void *buf, uint32_t cap)
{
	HANDLE f;
	if (!aw_open(name, false, &f)) return 0;
	uint32_t total = 0;
	while (total < cap) {
		IO_STATUS_BLOCK io = { 0, 0 };
		NTSTATUS st = NtReadFile(f, 0, 0, 0, &io, (uint8_t *)buf + total, cap - total, 0);
		if (!NT_SUCCESS(st) || !io.information) break;
		total += io.information;
	}
	NtClose(f);
	return total;
}
bool aw_write_file(const char *name, const void *buf, uint32_t len)
{
	HANDLE f;
	if (!aw_open(name, true, &f)) return false;
	IO_STATUS_BLOCK io = { 0, 0 };
	NTSTATUS st = NtWriteFile(f, 0, 0, 0, &io, buf, len, 0);
	NtFlushBuffersFile(f, &io);
	NtClose(f);
	return NT_SUCCESS(st);
}
bool aw_file_exists(const char *name)
{
	HANDLE f;
	if (!aw_open(name, false, &f)) return false;
	NtClose(f);
	return true;
}
/* One dir's atomic publish (v8.2 rework).
 * Rename-over-existing may be refused on FATX while a
 * reader (Manager) holds the destination open. The old
 * code latched rename off after 3 refusals and fell back
 * to a truncating FILE_OVERWRITE_IF overwrite forever:
 * every publish then emptied the file under the reader
 * and torn reads were permanent. Now:
 *  - rename is re-armed periodically (every 30th publish
 *    in a refusing dir tries rename again), never latched;
 *  - the fallback overwrite is non-truncating
 *    (FILE_OPEN_IF, write at offset 0, then set EOF), so
 *    a concurrent reader sees old, new, or a mix the
 *    parser's end sentinel rejects -- never an empty file;
 *  - the tmp file is also opened non-truncating with EOF
 *    set after the write, before rename;
 *  - flush is caller-chosen: guard/log-snapshot writes
 *    flush, the ephemeral 1 Hz status file does not. */
static AwAtomicStats aw_atomic_stats_data;
void aw_atomic_stats(AwAtomicStats *out)
{
	*out = aw_atomic_stats_data;
}
static bool aw_atomic_dir(uint32_t i, const char *name,
			  const void *buf, uint32_t len, bool flush)
{
	static uint32_t rename_fails[AW_NDIRS];
	static uint32_t since_rename_try[AW_NDIRS];
	char tmp[64];
	aw_snprintf(tmp, sizeof tmp, "%s.tmp", name);
	HANDLE f;
	bool try_rename = rename_fails[i] < 3 ||
		++since_rename_try[i] >= 30;
	if (try_rename) {
		since_rename_try[i] = 0;
		if (!aw_open_dir_disp(i, tmp, true, FILE_OPEN_IF, &f))
			return false;
		IO_STATUS_BLOCK io = { 0, 0 };
		NTSTATUS st = NtWriteFile(f, 0, 0, 0, &io, buf, len, 0);
		if (NT_SUCCESS(st)) {
			FILE_END_OF_FILE_INFORMATION eof;
			eof.end_of_file = len;
			NtSetInformationFile(f, &io, &eof, sizeof eof,
				FILE_END_OF_FILE_INFORMATION_CLASS);
			if (flush)
				NtFlushBuffersFile(f, &io);
			char path[160];
			aw_snprintf(path, sizeof path, "%s%s",
				    aw_dirs[i], name);
			FILE_RENAME_INFORMATION ren;
			memset(&ren, 0, sizeof ren);
			ren.replace_if_exists = 1;
			ren.root_directory = 0;
			ren.name.length = (uint16_t)strlen(path);
			ren.name.maximum_length = (uint16_t)strlen(path);
			ren.name.pointer = path;
			IO_STATUS_BLOCK rio = { 0, 0 };
			st = NtSetInformationFile(f, &rio, &ren,
				sizeof ren, FILE_RENAME_INFORMATION_CLASS);
			NtClose(f);
			if (NT_SUCCESS(st)) {
				rename_fails[i] = 0;
				aw_atomic_stats_data.rename_ok++;
				return true;
			}
			rename_fails[i]++;
			aw_atomic_stats_data.rename_fail++;
		} else {
			NtClose(f);
			return false; /* keep the old file intact */
		}
	}
	aw_atomic_stats_data.fallback++;
	if (!aw_open_dir_disp(i, name, true, FILE_OPEN_IF, &f))
		return false;
	IO_STATUS_BLOCK io = { 0, 0 };
	NTSTATUS st = NtWriteFile(f, 0, 0, 0, &io, buf, len, 0);
	if (NT_SUCCESS(st)) {
		FILE_END_OF_FILE_INFORMATION eof;
		eof.end_of_file = len;
		NtSetInformationFile(f, &io, &eof, sizeof eof,
			FILE_END_OF_FILE_INFORMATION_CLASS);
		if (flush)
			NtFlushBuffersFile(f, &io);
	}
	NtClose(f);
	return NT_SUCCESS(st);
}
bool aw_write_file_atomic(const char *name, const void *buf, uint32_t len)
{
	for (uint32_t i = 0; i < AW_NDIRS; i++)
		if (aw_atomic_dir(i, name, buf, len, true)) return true;
	return false;
}
bool aw_write_file_atomic_home(const char *name, const void *buf,
			       uint32_t len)
{
	return aw_atomic_dir(aw_home_dir, name, buf, len, true);
}
bool aw_write_file_atomic_home_noflush(const char *name,
				       const void *buf, uint32_t len)
{
	return aw_atomic_dir(aw_home_dir, name, buf, len, false);
}
bool aw_delete_file(const char *name)
{
	bool any = false;
	for (uint32_t i = 0; i < AW_NDIRS; i++) {
		HANDLE f;
		/* v49: FILE_OPEN, not FILE_OVERWRITE_IF - deleting must
		 * never create the file in dirs where it is absent. */
		if (!aw_open_dir_disp(i, name, true, FILE_OPEN, &f)) continue;
		FILE_DISPOSITION_INFORMATION disp = { 1 };
		IO_STATUS_BLOCK io = { 0, 0 };
		NTSTATUS st = NtSetInformationFile(f, &io, &disp, sizeof disp,
			FILE_DISPOSITION_INFORMATION_CLASS);
		NtClose(f);
		if (NT_SUCCESS(st)) any = true;
	}
	return any;
}
/* No toast at all (plug-freeze suspect removed in v25, kept out). */

/* v27 own logger: xsdk's plugin logger opens share-READ only, so
 * Aurora FTP could not read/delete the live log (Error 5). Open
 * share READ|WRITE|DELETE per line (append at EOF), keep a ring of
 * recent lines, and publish anytether_log_snapshot.txt periodically
 * (ipc_poll) so the log is readable even while the plugin runs.
 * v28 log rotation: at boot (aw_plugin_log_open, before the first
 * line of this boot) a log over 256 KB is truncated in place to a
 * header plus its last 64 KB tail (aligned to a line boundary),
 * so weeks of plug/session logs cannot grow without bound and the
 * most recent evidence survives. Chunked 4 KB copy, read offset
 * always ahead of write offset; best effort - any failure leaves
 * the log appendable as before. */
#define AW_FILE_SHARE_DELETE 0x00000004u
#define AW_LOG_MAX_BYTES (256u * 1024u)
#define AW_LOG_TAIL_BYTES (64u * 1024u)
static const char *aw_log_path;
static uint32_t aw_log_lock;
static char aw_log_ring[32768]; /* v8.3: 8 KB -> 32 KB tail */
static uint32_t aw_log_ring_len;
static bool aw_log_dirty; /* ring newer than snapshot file */
static uint32_t aw_log_file_bytes; /* estimated live log size */
static char aw_log_rotate_buf[4096];
/* Returns bytes kept (header+tail), or 0 if no rotation happened. */
static uint32_t aw_log_rotate(const char *path, uint32_t *old_size)
{
	ANSI_STRING as = { (uint16_t)strlen(path),
		(uint16_t)(strlen(path) + 1), (char *)path };
	OBJECT_ATTRIBUTES oa = { 0, &as, 0 };
	IO_STATUS_BLOCK io = { 0, 0 };
	HANDLE f;
	NTSTATUS st = NtCreateFile(&f,
		GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io, 0,
		FILE_ATTRIBUTE_NORMAL,
		FILE_SHARE_READ | FILE_SHARE_WRITE | AW_FILE_SHARE_DELETE,
		FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT);
	if (!NT_SUCCESS(st))
		return 0; /* no log yet: nothing to rotate */
	FILE_NETWORK_OPEN_INFORMATION info;
	st = NtQueryInformationFile(f, &io, &info, sizeof info,
		FILE_NETWORK_OPEN_INFORMATION_CLASS);
	if (!NT_SUCCESS(st)) {
		NtClose(f);
		return 0;
	}
	*old_size = info.end_of_file > 0xFFFFFFFFu ? 0xFFFFFFFFu :
		(uint32_t)info.end_of_file;
	if (info.end_of_file <= AW_LOG_MAX_BYTES) {
		NtClose(f);
		return 0;
	}
	uint64_t total = info.end_of_file;
	uint64_t tail_start = total - AW_LOG_TAIL_BYTES;
	uint32_t tail_len = AW_LOG_TAIL_BYTES;
	char header[96];
	int hlen = aw_snprintf(header, sizeof header,
		"plugin: v28 log rotated, kept last %u of %u bytes\n",
		(unsigned)tail_len, (unsigned)*old_size);
	if (hlen < 0 || hlen >= (int)sizeof header) {
		NtClose(f);
		return 0;
	}
	uint64_t write_at = 0;
	uint64_t zero = 0;
	st = NtWriteFile(f, 0, 0, 0, &io, header, (uint32_t)hlen, &zero);
	if (!NT_SUCCESS(st)) {
		NtClose(f);
		return 0;
	}
	write_at = (uint64_t)hlen;
	uint64_t read_at = tail_start;
	uint32_t remaining = tail_len;
	bool first = true;
	while (remaining) {
		uint32_t n = remaining > sizeof aw_log_rotate_buf
			? (uint32_t)sizeof aw_log_rotate_buf : remaining;
		st = NtReadFile(f, 0, 0, 0, &io, aw_log_rotate_buf, n,
			&read_at);
		if (!NT_SUCCESS(st) || !io.information)
			break;
		uint32_t got = io.information;
		uint32_t skip = 0;
		if (first) {
			/* Align the tail to a line boundary if one is near. */
			first = false;
			while (skip < got && skip < 512 &&
			    aw_log_rotate_buf[skip] != '\n')
				skip++;
			skip = skip < got && aw_log_rotate_buf[skip] == '\n'
				? skip + 1 : 0;
		}
		if (got > skip) {
			st = NtWriteFile(f, 0, 0, 0, &io,
				aw_log_rotate_buf + skip, got - skip, &write_at);
			if (!NT_SUCCESS(st))
				break;
			write_at += got - skip;
		}
		read_at += got;
		remaining -= got;
	}
	if (!remaining) {
		FILE_END_OF_FILE_INFORMATION eof;
		eof.end_of_file = write_at;
		NtSetInformationFile(f, &io, &eof, sizeof eof,
			FILE_END_OF_FILE_INFORMATION_CLASS);
	}
	NtFlushBuffersFile(f, &io);
	NtClose(f);
	return remaining ? 0 : (uint32_t)write_at;
}
void aw_plugin_log_open(const char *path)
{
	uint32_t old_size = 0;
	uint32_t kept = aw_log_rotate(path, &old_size);
	aw_log_path = path;
	aw_log_file_bytes = kept ? kept : old_size;
	aw_log_dirty = true;
	if (kept)
		aw_plugin_log("plugin: v28 log rotation %u -> %u bytes (tail kept)",
			(unsigned)old_size, (unsigned)kept);
}
void aw_plugin_log(const char *fmt, ...)
{
	char line[512];
	va_list ap; va_start(ap, fmt);
	int n = _vsnprintf(line, sizeof line - 1, fmt, ap);
	va_end(ap);
	if (n < 0 || n > (int)sizeof line - 1) {
		/* v8.3: mark truncation instead of silently
		 * cutting evidence mid-token. */
		n = (int)sizeof line - 1;
		memcpy(line + n - 10, "...[trunc]", 10);
	}
	line[n] = '\n';
	while (__sync_lock_test_and_set(&aw_log_lock, 1)) { }
	if ((uint32_t)n + 1 > sizeof aw_log_ring) {
		aw_log_ring_len = 0;
	} else if (aw_log_ring_len + (uint32_t)n + 1 > sizeof aw_log_ring) {
		uint32_t drop = at_ns_log_ring_drop(
			aw_log_ring, aw_log_ring_len,
			sizeof aw_log_ring / 2);
		memmove(aw_log_ring, aw_log_ring + drop,
			aw_log_ring_len - drop);
		aw_log_ring_len -= drop;
	}
	memcpy(aw_log_ring + aw_log_ring_len, line, (uint32_t)n + 1);
	aw_log_ring_len += (uint32_t)n + 1;
	aw_log_dirty = true;
	if (aw_log_path &&
	    at_ns_log_rotate_due(aw_log_file_bytes + (uint32_t)n + 1,
				 AW_LOG_MAX_BYTES)) {
		/* In-boot rotation keyed on estimated FILE
		 * size, not bytes appended this boot: boot-only
		 * rotation let the log reach 290 KB (v8 log
		 * line 1), and appended-only counting let a
		 * 200 KB boot log grow to ~456 KB. On failure
		 * re-baseline to the observed size so retry
		 * waits for another line, not a spin. */
		uint32_t old_size = 0;
		uint32_t kept = aw_log_rotate(aw_log_path, &old_size);
		aw_log_file_bytes = kept ? kept :
			(old_size > AW_LOG_MAX_BYTES ?
			 AW_LOG_MAX_BYTES - AW_LOG_TAIL_BYTES :
			 old_size); /* failed: retry after 64 KB */
	}
	if (aw_log_path) {
		ANSI_STRING as = { (uint16_t)strlen(aw_log_path),
			(uint16_t)(strlen(aw_log_path) + 1), (char *)aw_log_path };
		OBJECT_ATTRIBUTES oa = { 0, &as, 0 };
		IO_STATUS_BLOCK io = { 0, 0 };
		HANDLE f;
		NTSTATUS st = NtCreateFile(&f, GENERIC_WRITE | SYNCHRONIZE,
			&oa, &io, 0, FILE_ATTRIBUTE_NORMAL,
			FILE_SHARE_READ | FILE_SHARE_WRITE | AW_FILE_SHARE_DELETE,
			FILE_OPEN_IF, FILE_SYNCHRONOUS_IO_NONALERT);
		if (NT_SUCCESS(st)) {
			FILE_NETWORK_OPEN_INFORMATION info;
			st = NtQueryInformationFile(f, &io, &info, sizeof info,
				FILE_NETWORK_OPEN_INFORMATION_CLASS);
			if (NT_SUCCESS(st)) {
				st = NtWriteFile(f, 0, 0, 0, &io, line,
					(uint32_t)n + 1, &info.end_of_file);
				/* v8.3: count only bytes actually
				 * written; failed writes no longer
				 * drift rotation timing. */
				if (NT_SUCCESS(st))
					aw_log_file_bytes += io.information;
			}
			NtClose(f);
		}
	}
	__sync_lock_release(&aw_log_lock);
}
void aw_log_snapshot_write(void)
{
	static char snap[32768];
	uint32_t len;
	while (__sync_lock_test_and_set(&aw_log_lock, 1)) { }
	if (!aw_log_dirty) {
		__sync_lock_release(&aw_log_lock);
		return;
	}
	aw_log_dirty = false;
	len = aw_log_ring_len;
	memcpy(snap, aw_log_ring, len);
	__sync_lock_release(&aw_log_lock);
	/* Home dir only (beside the log): the any-dir atomic
	 * write could land the snapshot in a drive root while
	 * FTP looks in the plugin folder. This file is the
	 * sharing-violation-free RETR target: atomically
	 * replaced, never appended per line. */
	if (len && !aw_write_file_atomic_home(
			    "anytether_log_snapshot.txt", snap, len)) {
		while (__sync_lock_test_and_set(&aw_log_lock, 1)) { }
		aw_log_dirty = true; /* retry next publish */
		__sync_lock_release(&aw_log_lock);
	}
}
