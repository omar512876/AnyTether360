// SPDX-License-Identifier: GPL-3.0-or-later
// Kernel-only shim for the resident plugin: xsdk plugins link
// libxsdk_plugin.a alone (no newlib stdio/malloc), so the proven title
// driver code gets its few libc calls from here.
#ifndef TETHER360_PLUGIN_SHIM_H
#define TETHER360_PLUGIN_SHIM_H
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include "xsdk/kernel.h"
#include "xsdk/plugin.h"

void *memcpy(void *dst, const void *src, uint32_t n);
void *memset(void *dst, int c, uint32_t n);
void *memmove(void *dst, const void *src, uint32_t n);
int memcmp(const void *a, const void *b, uint32_t n);
uint32_t strlen(const char *s);
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, uint32_t n);
char *strchr(const char *s, int c);
int aw_snprintf(char *buf, uint32_t size, const char *fmt, ...);
#define snprintf aw_snprintf

// File helpers over NtCreateFile with device paths. Tries Hdd1 Apps folder,
// Hdd1 root, USB Apps folder, USB root (in that order) for reads.
uint32_t aw_read_file(const char *name, void *buf, uint32_t cap);
uint32_t aw_write_all(const char *name, const void *buf, uint32_t len);
bool aw_write_file(const char *name, const void *buf, uint32_t len);
// Atomic publish: write "<name>.tmp" in the first writable dir, flush,
// then rename over "<name>" in the same dir (Manager never reads a torn
// status file). Falls back to a non-truncating overwrite
// (FILE_OPEN_IF + write at 0 + set EOF) if rename is refused;
// rename is retried periodically, never latched off (v8.2:
// rename-over-existing fails sharing while the Manager holds
// the file open, and the old permanent truncating fallback
// produced torn reads forever after 3 refusals).
bool aw_write_file_atomic(const char *name, const void *buf, uint32_t len);
// v8.2 atomic-write counters for status diag/log summary.
typedef struct {
	uint32_t rename_ok;
	uint32_t rename_fail;
	uint32_t fallback; /* fallback overwrites taken */
} AwAtomicStats;
void aw_atomic_stats(AwAtomicStats *out);
bool aw_file_exists(const char *name);
// Delete every copy in the search dirs (IPC command consumption).
// v49: opens FILE_OPEN only - never creates the file it is deleting
// (v48 used FILE_OVERWRITE_IF, so a failed disposition left an empty
// copy behind in that dir: the boot-guard strike loop).
bool aw_delete_file(const char *name);
// v49 home dir: the first dir the alive marker landed in (set once in
// plugin_main from the aw_write_all mask). Guard files (risky marker,
// strikes, breadcrumb) are written ONLY there - beside the log, in
// the folder the user lists - never first-writable-dir fallback to
// HDD/USB root. Reads/deletes of guard files still sweep every dir
// so legacy stray copies from v48 are consumed and cleaned up.
void aw_set_home_dir(uint32_t write_all_mask);
uint32_t aw_home_dir_mask(void);
bool aw_write_file_home(const char *name, const void *buf, uint32_t len);
bool aw_write_file_home_once(const char *name, const void *buf, uint32_t len);
bool aw_file_exists_home(const char *name);
// v8 UI IPC lives in the home dir only (one open per poll, no
// 6-dir sweep in the pump; a stale copy in another dir can
// never shadow the live one).
uint32_t aw_read_file_home(const char *name, void *buf, uint32_t cap);
bool aw_write_file_atomic_home(const char *name, const void *buf,
                               uint32_t len);
// Same, without NtFlushBuffersFile: for the ephemeral 1 Hz
// status file only (v8.2). Guard/log writes keep flushing.
bool aw_write_file_atomic_home_noflush(const char *name,
                                       const void *buf,
                                       uint32_t len);
// v50 content-based guard state: delete/disposition does not stick on
// Omar's console, so guard files are never deleted to clear them.
// Read every search-dir copy individually and overwrite existing
// copies with new content (RISKY/CLEAR marker, strikes count).
uint32_t aw_dir_count(void);
bool aw_read_file_dir(uint32_t dir_index, const char *name, void *buf,
                      uint32_t cap, uint32_t *len_out);
uint32_t aw_write_file_existing(const char *name, const void *buf,
                                uint32_t len);
// v27 own logger (share READ|WRITE|DELETE; xsdk's was share-READ and
// blocked FTP reads of the live log) + periodic snapshot file.
// v28: aw_plugin_log_open rotates AnyTether360.log at boot when it
// exceeds 256 KB, keeping the last 64 KB tail in place.
void aw_plugin_log_open(const char *path);
void aw_plugin_log(const char *fmt, ...);
void aw_log_snapshot_write(void);
#endif
