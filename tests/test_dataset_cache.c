#include "crypto/randomx/randomx_internal.h"
#include "common/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utime.h>
#endif

static int g_checks = 0;
static int g_failures = 0;

static void check(int cond, const char *label) {
    g_checks++;
    if (!cond) {
        g_failures++;
        printf("[FAIL] %s\n", label);
    }
}

static void set_env_var(const char *name, const char *value) {
#ifdef _WIN32
    SetEnvironmentVariableA(name, value);
#else
    if (value) setenv(name, value, 1);
    else unsetenv(name);
#endif
}

static void make_seed(uint8_t out[32], uint8_t tag) {
    for (int i = 0; i < 32; i++) {
        out[i] = (uint8_t)(tag * 31u + (uint8_t)i);
    }
}

static void seed_path(const char *dir, const uint8_t *seed, size_t seed_len, char *out, size_t out_size) {
    char hex[65];
    size_t n = seed_len < 32 ? seed_len : 32;
    for (size_t i = 0; i < n; i++) {
        snprintf(hex + i * 2, 3, "%02x", seed[i]);
    }
    hex[n * 2] = '\0';
#ifdef _WIN32
    snprintf(out, out_size, "%s\\dataset_%s.bin", dir, hex);
#else
    snprintf(out, out_size, "%s/dataset_%s.bin", dir, hex);
#endif
}

static int file_exists(const char *path) {
#ifdef _WIN32
    DWORD attr = GetFileAttributesA(path);
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
#else
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
#endif
}

static void set_file_mtime_offset_sec(const char *path, int offset_sec) {
#ifdef _WIN32
    HANDLE h = CreateFileA(path, FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        ULARGE_INTEGER uli;
        uli.LowPart = ft.dwLowDateTime;
        uli.HighPart = ft.dwHighDateTime;
        int64_t delta = (int64_t)offset_sec * 10000000LL;
        uli.QuadPart = (uint64_t)((int64_t)uli.QuadPart + delta);
        ft.dwLowDateTime = uli.LowPart;
        ft.dwHighDateTime = uli.HighPart;
        SetFileTime(h, NULL, &ft, &ft);
        CloseHandle(h);
    }
#else
    struct stat st;
    if (stat(path, &st) == 0) {
        struct utimbuf tb;
        tb.actime = st.st_atime + offset_sec;
        tb.modtime = st.st_mtime + offset_sec;
        utime(path, &tb);
    }
#endif
}

static void create_dummy_file(const char *path, const char *content) {
    FILE *f = fopen(path, "wb");
    if (f) {
        fwrite(content, 1, strlen(content), f);
        fclose(f);
    }
}

static void remove_dir_recursive(const char *dir) {
#ifdef _WIN32
    WIN32_FIND_DATAA fd;
    char pattern[1024];
    snprintf(pattern, sizeof(pattern), "%s\\*", dir);
    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
            char full[1024];
            snprintf(full, sizeof(full), "%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                remove_dir_recursive(full);
            } else {
                DeleteFileA(full);
            }
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryA(dir);
#else
    DIR *d = opendir(dir);
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
            char full[1024];
            snprintf(full, sizeof(full), "%s/%s", dir, ent->d_name);
            struct stat st;
            if (stat(full, &st) == 0 && S_ISDIR(st.st_mode)) {
                remove_dir_recursive(full);
            } else {
                unlink(full);
            }
        }
        closedir(d);
    }
    rmdir(dir);
#endif
}

int main(void) {
    log_init(LOG_WARN);

    char test_dir[512];
#ifdef _WIN32
    char temp_base[MAX_PATH];
    GetTempPathA(MAX_PATH, temp_base);
    snprintf(test_dir, sizeof(test_dir), "%sxmr_miner_ds_cache_test_%lu",
             temp_base, (unsigned long)GetCurrentProcessId());
#else
    snprintf(test_dir, sizeof(test_dir), "/tmp/xmr_miner_ds_cache_test_%lu",
             (unsigned long)getpid());
#endif
    remove_dir_recursive(test_dir);

    set_env_var("RX_DATASET_CACHE_DIR", test_dir);
    set_env_var("RX_NO_DATASET_CACHE", NULL);
    set_env_var("RX_DATASET_CACHE_MAX_FILES", NULL);

    /* Lightweight 64-item dataset buffer (4 KB) so tests run instantly without 2 GB I/O */
    enum { TEST_ITEMS = 64, TEST_BYTES = TEST_ITEMS * RX_CACHE_LINE_SIZE };
    uint8_t buf_src[TEST_BYTES];
    uint8_t buf_dst[TEST_BYTES];
    rx_dataset ds_src = { buf_src, 0, 0 };
    rx_dataset ds_dst = { buf_dst, 0, 0 };

    uint8_t s1[32], s2[32], s3[32], s4[32];
    make_seed(s1, 1);
    make_seed(s2, 2);
    make_seed(s3, 3);
    make_seed(s4, 4);

    char p1[1024], p2[1024], p3[1024], p4[1024];
    seed_path(test_dir, s1, sizeof(s1), p1, sizeof(p1));
    seed_path(test_dir, s2, sizeof(s2), p2, sizeof(p2));
    seed_path(test_dir, s3, sizeof(s3), p3, sizeof(p3));
    seed_path(test_dir, s4, sizeof(s4), p4, sizeof(p4));

    /* 1. Save & load roundtrip + checksum integrity */
    for (size_t i = 0; i < TEST_BYTES; i++) buf_src[i] = (uint8_t)((i * 13 + 7) & 0xFF);
    memset(buf_dst, 0, sizeof(buf_dst));

    check(rx_save_dataset_cache(&ds_src, s1, sizeof(s1), 0, TEST_ITEMS) == 1, "save seed 1");
    check(file_exists(p1), "seed 1 file exists on disk");
    check(rx_try_load_dataset_cache(&ds_dst, s1, sizeof(s1), 0, TEST_ITEMS) == 1, "load seed 1");
    check(memcmp(buf_src, buf_dst, TEST_BYTES) == 0, "loaded data matches saved data");

    /* 1b. Non-zero start_item offset roundtrip */
    memset(buf_dst, 0, sizeof(buf_dst));
    check(rx_save_dataset_cache(&ds_src, s1, sizeof(s1), 8, 16) == 1, "save partial range start=8 count=16");
    check(rx_try_load_dataset_cache(&ds_dst, s1, sizeof(s1), 8, 16) == 1, "load partial range start=8 count=16");
    check(memcmp(buf_src + 8 * RX_CACHE_LINE_SIZE, buf_dst + 8 * RX_CACHE_LINE_SIZE, 16 * RX_CACHE_LINE_SIZE) == 0,
          "partial range data matches");
    /* Restore full range for seed 1 */
    check(rx_save_dataset_cache(&ds_src, s1, sizeof(s1), 0, TEST_ITEMS) == 1, "re-save full seed 1");

    /* 1c. Corrupted file is rejected by checksum */
    {
        FILE *cf = fopen(p1, "r+b");
        if (cf) {
            fseek(cf, 128, SEEK_SET);
            int b = fgetc(cf);
            fseek(cf, 128, SEEK_SET);
            fputc(b ^ 0xFF, cf);
            fclose(cf);
        }
        check(rx_try_load_dataset_cache(&ds_dst, s1, sizeof(s1), 0, TEST_ITEMS) == 0,
              "corrupted cache rejected by checksum");
        /* Re-save valid seed 1 (atomic replace) */
        check(rx_save_dataset_cache(&ds_src, s1, sizeof(s1), 0, TEST_ITEMS) == 1,
              "atomic re-save overwrites corrupted cache");
        check(rx_try_load_dataset_cache(&ds_dst, s1, sizeof(s1), 0, TEST_ITEMS) == 1,
              "re-saved cache loads cleanly");
    }

    /* 2. Auto-pruning on save with default max_files = 2 */
    set_file_mtime_offset_sec(p1, -300);

    for (size_t i = 0; i < TEST_BYTES; i++) buf_src[i] ^= 0x55;
    check(rx_save_dataset_cache(&ds_src, s2, sizeof(s2), 0, TEST_ITEMS) == 1, "save seed 2");
    set_file_mtime_offset_sec(p2, -200);
    check(file_exists(p1) && file_exists(p2), "both seed 1 and seed 2 kept under default limit 2");

    for (size_t i = 0; i < TEST_BYTES; i++) buf_src[i] ^= 0x33;
    check(rx_save_dataset_cache(&ds_src, s3, sizeof(s3), 0, TEST_ITEMS) == 1, "save seed 3");
    set_file_mtime_offset_sec(p3, -100);
    check(!file_exists(p1), "oldest seed 1 auto-pruned after saving seed 3");
    check(file_exists(p2) && file_exists(p3), "newest 2 seeds (2 & 3) retained");

    /* 3. Non-cache files and .tmp files must never be touched by pruning */
    char other_txt[1024], tmp_file[1024];
#ifdef _WIN32
    snprintf(other_txt, sizeof(other_txt), "%s\\readme.txt", test_dir);
    snprintf(tmp_file, sizeof(tmp_file), "%s\\dataset_deadbeef.bin.tmp", test_dir);
#else
    snprintf(other_txt, sizeof(other_txt), "%s/readme.txt", test_dir);
    snprintf(tmp_file, sizeof(tmp_file), "%s/dataset_deadbeef.bin.tmp", test_dir);
#endif
    create_dummy_file(other_txt, "keep me");
    create_dummy_file(tmp_file, "in-progress");
    set_file_mtime_offset_sec(other_txt, -9999);
    set_file_mtime_offset_sec(tmp_file, -9999);

    for (size_t i = 0; i < TEST_BYTES; i++) buf_src[i] ^= 0xAA;
    check(rx_save_dataset_cache(&ds_src, s4, sizeof(s4), 0, TEST_ITEMS) == 1, "save seed 4");
    check(!file_exists(p2), "seed 2 auto-pruned after saving seed 4");
    check(file_exists(p3) && file_exists(p4), "seeds 3 & 4 retained");
    check(file_exists(other_txt), "non-cache file untouched by pruning");
    check(file_exists(tmp_file), ".tmp file untouched by pruning");

    /* 4. Active seed is ALWAYS preserved on load even if its mtime is oldest */
    set_env_var("RX_DATASET_CACHE_MAX_FILES", "5");
    check(rx_save_dataset_cache(&ds_src, s1, sizeof(s1), 0, TEST_ITEMS) == 1, "save seed 1 under max=5");
    check(rx_save_dataset_cache(&ds_src, s2, sizeof(s2), 0, TEST_ITEMS) == 1, "save seed 2 under max=5");
    /* Make s1 artificially the oldest among {s1, s2, s3, s4} */
    set_file_mtime_offset_sec(p1, -1000);
    set_file_mtime_offset_sec(p2, -500);
    set_file_mtime_offset_sec(p3, -200);
    set_file_mtime_offset_sec(p4, -50);

    /* Now switch limit back to 2 and load s1: s1 MUST survive + newest other (s4) */
    set_env_var("RX_DATASET_CACHE_MAX_FILES", "2");
    memset(buf_dst, 0, sizeof(buf_dst));
    check(rx_try_load_dataset_cache(&ds_dst, s1, sizeof(s1), 0, TEST_ITEMS) == 1, "load oldest seed 1");
    check(file_exists(p1), "active loaded seed 1 preserved despite oldest original mtime");
    check(file_exists(p4), "newest other seed 4 preserved");
    check(!file_exists(p2) && !file_exists(p3), "stale seeds 2 & 3 pruned on load");

    /* 5. Explicit rx_prune_dataset_caches with max_files = 1 preserves keep_seed */
    set_file_mtime_offset_sec(p1, -1000);
    set_file_mtime_offset_sec(p4, -10);
    size_t removed = rx_prune_dataset_caches(s1, sizeof(s1), 1);
    check(removed == 1, "explicit prune max=1 removed 1 file");
    check(file_exists(p1) && !file_exists(p4), "explicit prune kept keep_seed even when older");

    /* 6. rx_cleanup_old_dataset_caches respects max_files (does not wipe active cache) */
    set_env_var("RX_DATASET_CACHE_MAX_FILES", "1");
    rx_cleanup_old_dataset_caches();
    check(file_exists(p1), "cleanup_old_dataset_caches keeps newest file up to max_files");

    /* 7. RX_NO_DATASET_CACHE=1 disables save, load, and prune completely */
    set_env_var("RX_NO_DATASET_CACHE", "1");
    check(rx_save_dataset_cache(&ds_src, s2, sizeof(s2), 0, TEST_ITEMS) == 0, "save disabled by RX_NO_DATASET_CACHE");
    check(!file_exists(p2), "no file written when RX_NO_DATASET_CACHE=1");
    check(rx_try_load_dataset_cache(&ds_dst, s1, sizeof(s1), 0, TEST_ITEMS) == 0, "load disabled by RX_NO_DATASET_CACHE");
    check(rx_prune_dataset_caches(s2, sizeof(s2), 1) == 0, "prune disabled by RX_NO_DATASET_CACHE");
    check(file_exists(p1), "existing file untouched when RX_NO_DATASET_CACHE=1");

    /* Cleanup temp test directory */
    set_env_var("RX_NO_DATASET_CACHE", NULL);
    set_env_var("RX_DATASET_CACHE_DIR", NULL);
    set_env_var("RX_DATASET_CACHE_MAX_FILES", NULL);
    remove_dir_recursive(test_dir);

    printf("%s: %d checks, %d failures\n",
           g_failures == 0 ? "[PASS]" : "[FAIL]", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
