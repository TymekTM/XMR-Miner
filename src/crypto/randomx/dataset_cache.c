#include "randomx_internal.h"
#include "common/log.h"
#ifdef _WIN32
#include <windows.h>
#include <io.h>
#else
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utime.h>
#endif
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DS_CACHE_MAGIC 0x58524443u
#define DS_CACHE_VERSION 1u
#define DS_CACHE_DEFAULT_MAX_FILES 2u

#pragma pack(push, 1)
typedef struct {
    uint32_t magic;
    uint32_t version;
    uint8_t seed[64];
    uint32_t start_item;
    uint32_t count;
    uint64_t checksum;
} ds_cache_header_t;
#pragma pack(pop)

typedef struct {
    char name[260];
    uint64_t mtime;
    uint64_t size;
    int is_keep;
} ds_cache_entry_t;

static uint64_t compute_checksum(const uint8_t *data, size_t len) {
    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i += 64) {
        size_t chunk = (i + 64 <= len) ? 64 : (len - i);
        for (size_t j = 0; j < chunk; j++) {
            hash ^= data[i + j];
            hash *= 1099511628211ULL;
        }
    }
    return hash;
}

static void format_seed_hex(const uint8_t *seed, size_t seed_len, char *out, size_t out_size) {
    if (!out || out_size == 0) return;
    size_t n = seed_len < 32 ? seed_len : 32;
    if (n * 2 + 1 > out_size) {
        n = (out_size - 1) / 2;
    }
    for (size_t i = 0; i < n; i++) {
        snprintf(out + i * 2, 3, "%02x", seed[i]);
    }
    out[n * 2] = '\0';
}

static void format_cache_filename(const uint8_t *seed, size_t seed_len, char *out, size_t out_size) {
    char seed_hex[65];
    format_seed_hex(seed, seed_len, seed_hex, sizeof(seed_hex));
    snprintf(out, out_size, "dataset_%s.bin", seed_hex);
}

static int get_env_str(const char *name, char *out, size_t out_size) {
    if (!out || out_size == 0) return 0;
    out[0] = '\0';
#ifdef _WIN32
    DWORD len = GetEnvironmentVariableA(name, out, (DWORD)out_size);
    if (len == 0 || len >= out_size) {
        out[0] = '\0';
        return 0;
    }
    return 1;
#else
    const char *v = getenv(name);
    if (!v || !*v) return 0;
    snprintf(out, out_size, "%s", v);
    return 1;
#endif
}

static int cache_disabled(void) {
    char val[64];
    if (!get_env_str("RX_NO_DATASET_CACHE", val, sizeof(val))) return 0;
    return val[0] != '\0' && strcmp(val, "0") != 0;
}

static size_t get_max_cache_files(size_t override_max) {
    if (override_max > 0) return override_max;
    char val[64];
    if (get_env_str("RX_DATASET_CACHE_MAX_FILES", val, sizeof(val))) {
        char *end = NULL;
        unsigned long long parsed = strtoull(val, &end, 10);
        if (end != val && parsed >= 1) {
            return (size_t)parsed;
        }
    }
    return DS_CACHE_DEFAULT_MAX_FILES;
}

static void strip_trailing_seps(char *path) {
    size_t len = strlen(path);
    while (len > 1 && (path[len - 1] == '\\' || path[len - 1] == '/')) {
#ifdef _WIN32
        if (len == 3 && path[1] == ':') break; /* preserve drive root like C:\ */
#endif
        path[--len] = '\0';
    }
}

static int is_dataset_cache_filename(const char *name) {
    if (!name) return 0;
    size_t len = strlen(name);
    if (len <= 12) return 0; /* "dataset_" (8) + at least 1 char + ".bin" (4) */
#ifdef _WIN32
    if (_strnicmp(name, "dataset_", 8) != 0) return 0;
    if (_stricmp(name + len - 4, ".bin") != 0) return 0;
#else
    if (strncmp(name, "dataset_", 8) != 0) return 0;
    if (strcmp(name + len - 4, ".bin") != 0) return 0;
#endif
    return 1;
}

static int filename_matches(const char *a, const char *b) {
    if (!a || !b) return 0;
#ifdef _WIN32
    return _stricmp(a, b) == 0;
#else
    return strcmp(a, b) == 0;
#endif
}

static int cmp_cache_entry(const void *pa, const void *pb) {
    const ds_cache_entry_t *a = (const ds_cache_entry_t *)pa;
    const ds_cache_entry_t *b = (const ds_cache_entry_t *)pb;
    if (a->is_keep != b->is_keep) return b->is_keep - a->is_keep;
    if (a->mtime != b->mtime) return (a->mtime < b->mtime) ? 1 : -1;
    return strcmp(b->name, a->name);
}

static int get_cache_dir(char *out, size_t out_size) {
    if (!out || out_size == 0) return 0;
    if (get_env_str("RX_DATASET_CACHE_DIR", out, out_size)) {
        strip_trailing_seps(out);
        return out[0] != '\0';
    }
#ifdef _WIN32
    char app_data[MAX_PATH];
    if (!get_env_str("APPDATA", app_data, sizeof(app_data))) {
        DWORD len = GetTempPathA(MAX_PATH, app_data);
        if (len == 0 || len >= MAX_PATH) return 0;
    }
    strip_trailing_seps(app_data);
    snprintf(out, out_size, "%s\\xmrig-dataset-cache", app_data);
    return 1;
#else
    char env_buf[1024];
    if (get_env_str("XDG_CACHE_HOME", env_buf, sizeof(env_buf))) {
        strip_trailing_seps(env_buf);
        snprintf(out, out_size, "%s/xmr-miner-dataset-cache", env_buf);
    } else if (get_env_str("HOME", env_buf, sizeof(env_buf))) {
        strip_trailing_seps(env_buf);
        snprintf(out, out_size, "%s/.cache/xmr-miner-dataset-cache", env_buf);
    } else {
        snprintf(out, out_size, "/tmp/xmr-miner-dataset-cache");
    }
    return 1;
#endif
}

static void ensure_dir_exists(const char *dir) {
    if (!dir || !*dir) return;
    char tmp[2048];
    snprintf(tmp, sizeof(tmp), "%s", dir);
    strip_trailing_seps(tmp);

    size_t len = strlen(tmp);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '\\' || tmp[i] == '/') {
#ifdef _WIN32
            if (i == 2 && tmp[1] == ':') continue; /* skip C:\ */
#endif
            char saved = tmp[i];
            tmp[i] = '\0';
#ifdef _WIN32
            CreateDirectoryA(tmp, NULL);
#else
            mkdir(tmp, 0755);
#endif
            tmp[i] = saved;
        }
    }
#ifdef _WIN32
    CreateDirectoryA(tmp, NULL);
#else
    mkdir(tmp, 0755);
#endif
}

static int get_cache_path(const uint8_t *seed, size_t seed_len, int create_dir,
                          char *out, size_t out_size) {
    char dir[1024];
    if (!get_cache_dir(dir, sizeof(dir))) return 0;
    if (create_dir) {
        ensure_dir_exists(dir);
    }
    char fname[128];
    format_cache_filename(seed, seed_len, fname, sizeof(fname));
#ifdef _WIN32
    snprintf(out, out_size, "%s\\%s", dir, fname);
#else
    snprintf(out, out_size, "%s/%s", dir, fname);
#endif
    return 1;
}

static void touch_file_mtime(const char *path) {
#ifdef _WIN32
    HANDLE h = CreateFileA(path, FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        SetFileTime(h, NULL, &ft, &ft);
        CloseHandle(h);
    }
#else
    (void)utime(path, NULL);
#endif
}

size_t rx_prune_dataset_caches(const uint8_t *keep_seed, size_t keep_seed_len, size_t max_files) {
    if (cache_disabled()) return 0;

    char dir[1024];
    if (!get_cache_dir(dir, sizeof(dir))) return 0;

    size_t limit = get_max_cache_files(max_files);
    char keep_name[128] = {0};
    int has_keep = (keep_seed != NULL && keep_seed_len > 0);
    if (has_keep) {
        format_cache_filename(keep_seed, keep_seed_len, keep_name, sizeof(keep_name));
    }

    ds_cache_entry_t *entries = NULL;
    size_t count = 0;
    size_t capacity = 0;

#ifdef _WIN32
    WIN32_FIND_DATAA fd;
    char search_path[1200];
    snprintf(search_path, sizeof(search_path), "%s\\dataset_*.bin", dir);

    HANDLE hFind = FindFirstFileA(search_path, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return 0;

    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (!is_dataset_cache_filename(fd.cFileName)) continue;

        if (count == capacity) {
            size_t new_cap = capacity ? capacity * 2 : 16;
            ds_cache_entry_t *grown = (ds_cache_entry_t *)realloc(entries, new_cap * sizeof(ds_cache_entry_t));
            if (!grown) break;
            entries = grown;
            capacity = new_cap;
        }
        ds_cache_entry_t *e = &entries[count++];
        memset(e, 0, sizeof(*e));
        snprintf(e->name, sizeof(e->name), "%s", fd.cFileName);
        e->mtime = ((uint64_t)fd.ftLastWriteTime.dwHighDateTime << 32) |
                   (uint64_t)fd.ftLastWriteTime.dwLowDateTime;
        e->size = ((uint64_t)fd.nFileSizeHigh << 32) | (uint64_t)fd.nFileSizeLow;
        e->is_keep = (has_keep && filename_matches(fd.cFileName, keep_name)) ? 1 : 0;
    } while (FindNextFileA(hFind, &fd));

    FindClose(hFind);
#else
    DIR *d = opendir(dir);
    if (!d) return 0;

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (!is_dataset_cache_filename(ent->d_name)) continue;

        char full_path[2048];
        snprintf(full_path, sizeof(full_path), "%s/%s", dir, ent->d_name);
        struct stat st;
        if (stat(full_path, &st) != 0 || !S_ISREG(st.st_mode)) continue;

        if (count == capacity) {
            size_t new_cap = capacity ? capacity * 2 : 16;
            ds_cache_entry_t *grown = (ds_cache_entry_t *)realloc(entries, new_cap * sizeof(ds_cache_entry_t));
            if (!grown) break;
            entries = grown;
            capacity = new_cap;
        }
        ds_cache_entry_t *e = &entries[count++];
        memset(e, 0, sizeof(*e));
        snprintf(e->name, sizeof(e->name), "%s", ent->d_name);
#if defined(__APPLE__)
        e->mtime = (uint64_t)st.st_mtimespec.tv_sec * 1000000000ULL + (uint64_t)st.st_mtimespec.tv_nsec;
#elif defined(_POSIX_C_SOURCE) && _POSIX_C_SOURCE >= 200809L
        e->mtime = (uint64_t)st.st_mtim.tv_sec * 1000000000ULL + (uint64_t)st.st_mtim.tv_nsec;
#else
        e->mtime = (uint64_t)st.st_mtime * 1000000000ULL;
#endif
        e->size = (uint64_t)st.st_size;
        e->is_keep = (has_keep && filename_matches(ent->d_name, keep_name)) ? 1 : 0;
    }
    closedir(d);
#endif

    if (count <= limit) {
        free(entries);
        return 0;
    }

    qsort(entries, count, sizeof(ds_cache_entry_t), cmp_cache_entry);

    size_t removed = 0;
    for (size_t i = limit; i < count; i++) {
        char full_path[2048];
#ifdef _WIN32
        snprintf(full_path, sizeof(full_path), "%s\\%s", dir, entries[i].name);
        if (DeleteFileA(full_path)) {
            removed++;
            LOG_INFO("[DATASET] Pruned old cache file: %s (%.1f MB)",
                     entries[i].name, (double)entries[i].size / (1024.0 * 1024.0));
        } else {
            LOG_WARN("[DATASET] Failed to prune old cache file: %s (err=%lu)",
                     entries[i].name, (unsigned long)GetLastError());
        }
#else
        snprintf(full_path, sizeof(full_path), "%s/%s", dir, entries[i].name);
        if (unlink(full_path) == 0) {
            removed++;
            LOG_INFO("[DATASET] Pruned old cache file: %s (%.1f MB)",
                     entries[i].name, (double)entries[i].size / (1024.0 * 1024.0));
        } else {
            LOG_WARN("[DATASET] Failed to prune old cache file: %s (errno=%d)",
                     entries[i].name, errno);
        }
#endif
    }

    free(entries);
    return removed;
}

void rx_cleanup_old_dataset_caches(void) {
    rx_prune_dataset_caches(NULL, 0, 0);
}

#ifdef _WIN32

int rx_try_load_dataset_cache(rx_dataset *ds, const uint8_t *seed, size_t seed_len,
                              uint32_t start_item, uint32_t count) {
    if (cache_disabled()) return 0;

    char path[2048];
    if (!get_cache_path(seed, seed_len, 0, path, sizeof(path))) return 0;

    HANDLE hFile = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                               OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return 0;

    ds_cache_header_t header;
    DWORD bytesRead;
    if (!ReadFile(hFile, &header, sizeof(header), &bytesRead, NULL) || bytesRead != sizeof(header)) {
        CloseHandle(hFile);
        return 0;
    }

    if (header.magic != DS_CACHE_MAGIC || header.version != DS_CACHE_VERSION) {
        CloseHandle(hFile);
        return 0;
    }

    uint8_t expected_seed[64];
    memset(expected_seed, 0, sizeof(expected_seed));
    memcpy(expected_seed, seed, seed_len < 64 ? seed_len : 64);

    if (memcmp(header.seed, expected_seed, 64) != 0 ||
        header.start_item != start_item || header.count != count) {
        CloseHandle(hFile);
        return 0;
    }

    size_t data_size = (size_t)count * RX_CACHE_LINE_SIZE;
    LOG_INFO("[DATASET] Loading cached dataset from disk (%.1f MB)...", (double)data_size / (1024.0 * 1024.0));

    LARGE_INTEGER file_size;
    if (!GetFileSizeEx(hFile, &file_size)) {
        CloseHandle(hFile);
        return 0;
    }
    size_t expected = sizeof(header) + data_size;
    if ((size_t)file_size.QuadPart != expected) {
        LOG_WARN("[DATASET] Cache file size mismatch (expected %zu, got %lld)", expected, file_size.QuadPart);
        CloseHandle(hFile);
        return 0;
    }

    size_t total_read = 0;
    uint64_t running_checksum = 14695981039346656037ULL;
    uint8_t *ptr = ds->memory + (size_t)start_item * RX_CACHE_LINE_SIZE;

    while (total_read < data_size) {
        DWORD to_read = (data_size - total_read > 16 * 1024 * 1024)
                            ? 16 * 1024 * 1024
                            : (DWORD)(data_size - total_read);
        if (!ReadFile(hFile, ptr + total_read, to_read, &bytesRead, NULL) || bytesRead == 0) {
            LOG_WARN("[DATASET] Failed to read cached dataset");
            CloseHandle(hFile);
            return 0;
        }
        for (DWORD i = 0; i < bytesRead; i++) {
            running_checksum ^= ptr[total_read + i];
            running_checksum *= 1099511628211ULL;
        }
        total_read += bytesRead;
    }

    CloseHandle(hFile);

    if (running_checksum != header.checksum) {
        LOG_WARN("[DATASET] Cached dataset checksum mismatch, regenerating");
        return 0;
    }

    touch_file_mtime(path);
    rx_prune_dataset_caches(seed, seed_len, 0);
    LOG_INFO("[DATASET] Cached dataset loaded successfully");
    return 1;
}

int rx_save_dataset_cache(rx_dataset *ds, const uint8_t *seed, size_t seed_len,
                          uint32_t start_item, uint32_t count) {
    if (cache_disabled()) return 0;

    char path[2048];
    char tmp_path[2120];
    if (!get_cache_path(seed, seed_len, 1, path, sizeof(path))) return 0;
    snprintf(tmp_path, sizeof(tmp_path), "%s.%lu.tmp", path, (unsigned long)GetCurrentProcessId());

    size_t data_size = (size_t)count * RX_CACHE_LINE_SIZE;
    const uint8_t *src = ds->memory + (size_t)start_item * RX_CACHE_LINE_SIZE;

    LOG_INFO("[DATASET] Computing checksum for cache save...");
    uint64_t checksum = compute_checksum(src, data_size);

    ds_cache_header_t header;
    memset(&header, 0, sizeof(header));
    header.magic = DS_CACHE_MAGIC;
    header.version = DS_CACHE_VERSION;
    memcpy(header.seed, seed, seed_len < 64 ? seed_len : 64);
    header.start_item = start_item;
    header.count = count;
    header.checksum = checksum;

    HANDLE hFile = CreateFileA(tmp_path, GENERIC_WRITE, 0, NULL,
                               CREATE_ALWAYS, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        LOG_WARN("[DATASET] Cannot create cache file: %s", tmp_path);
        return 0;
    }

    DWORD bytesWritten;
    if (!WriteFile(hFile, &header, sizeof(header), &bytesWritten, NULL) || bytesWritten != sizeof(header)) {
        CloseHandle(hFile);
        DeleteFileA(tmp_path);
        return 0;
    }

    size_t total_written = 0;
    while (total_written < data_size) {
        DWORD to_write = (data_size - total_written > 16 * 1024 * 1024)
                             ? 16 * 1024 * 1024
                             : (DWORD)(data_size - total_written);
        if (!WriteFile(hFile, src + total_written, to_write, &bytesWritten, NULL) || bytesWritten == 0) {
            CloseHandle(hFile);
            DeleteFileA(tmp_path);
            return 0;
        }
        total_written += bytesWritten;
    }

    FlushFileBuffers(hFile);
    CloseHandle(hFile);

    if (!MoveFileExA(tmp_path, path, MOVEFILE_REPLACE_EXISTING)) {
        LOG_WARN("[DATASET] Failed to finalize cache file: %s (err=%lu)",
                 path, (unsigned long)GetLastError());
        DeleteFileA(tmp_path);
        return 0;
    }

    LOG_INFO("[DATASET] Cached dataset saved to disk (%.1f MB)", (double)data_size / (1024.0 * 1024.0));
    rx_prune_dataset_caches(seed, seed_len, 0);
    return 1;
}

#else /* POSIX */

int rx_try_load_dataset_cache(rx_dataset *ds, const uint8_t *seed, size_t seed_len,
                              uint32_t start_item, uint32_t count) {
    if (cache_disabled()) return 0;

    char path[2048];
    if (!get_cache_path(seed, seed_len, 0, path, sizeof(path))) return 0;
    FILE *f = fopen(path, "rb");
    if (!f) return 0;

    ds_cache_header_t header;
    if (fread(&header, sizeof(header), 1, f) != 1 ||
        header.magic != DS_CACHE_MAGIC || header.version != DS_CACHE_VERSION) {
        fclose(f);
        return 0;
    }
    uint8_t expected_seed[64];
    memset(expected_seed, 0, sizeof(expected_seed));
    memcpy(expected_seed, seed, seed_len < 64 ? seed_len : 64);
    if (memcmp(header.seed, expected_seed, 64) != 0 ||
        header.start_item != start_item || header.count != count) {
        fclose(f);
        return 0;
    }
    size_t data_size = (size_t)count * RX_CACHE_LINE_SIZE;
    LOG_INFO("[DATASET] Loading cached dataset from disk (%.1f MB)...", (double)data_size / (1024.0 * 1024.0));
    uint8_t *dst = ds->memory + (size_t)start_item * RX_CACHE_LINE_SIZE;
    size_t total = 0;
    while (total < data_size) {
        size_t chunk = data_size - total > (64u << 20) ? (64u << 20) : data_size - total;
        size_t got = fread(dst + total, 1, chunk, f);
        if (got == 0) break;
        total += got;
    }
    fclose(f);
    if (total != data_size) {
        LOG_WARN("[DATASET] Cache file truncated");
        return 0;
    }
    if (compute_checksum(dst, data_size) != header.checksum) {
        LOG_WARN("[DATASET] Cached dataset checksum mismatch, regenerating");
        return 0;
    }
    touch_file_mtime(path);
    rx_prune_dataset_caches(seed, seed_len, 0);
    LOG_INFO("[DATASET] Cached dataset loaded successfully");
    return 1;
}

int rx_save_dataset_cache(rx_dataset *ds, const uint8_t *seed, size_t seed_len,
                          uint32_t start_item, uint32_t count) {
    if (cache_disabled()) return 0;

    char path[2048];
    char tmp[2120];
    if (!get_cache_path(seed, seed_len, 1, path, sizeof(path))) return 0;
    snprintf(tmp, sizeof(tmp), "%s.%lu.tmp", path, (unsigned long)getpid());
    size_t data_size = (size_t)count * RX_CACHE_LINE_SIZE;
    const uint8_t *src = ds->memory + (size_t)start_item * RX_CACHE_LINE_SIZE;

    ds_cache_header_t header;
    memset(&header, 0, sizeof(header));
    header.magic = DS_CACHE_MAGIC;
    header.version = DS_CACHE_VERSION;
    memcpy(header.seed, seed, seed_len < 64 ? seed_len : 64);
    header.start_item = start_item;
    header.count = count;
    header.checksum = compute_checksum(src, data_size);

    FILE *f = fopen(tmp, "wb");
    if (!f) {
        LOG_WARN("[DATASET] Cannot create cache file: %s", tmp);
        return 0;
    }
    int ok = fwrite(&header, sizeof(header), 1, f) == 1 &&
             fwrite(src, 1, data_size, f) == data_size;
    ok = (fclose(f) == 0) && ok;
    if (!ok || rename(tmp, path) != 0) {
        remove(tmp);
        return 0;
    }
    LOG_INFO("[DATASET] Cached dataset saved to %s (%.1f MB)", path, (double)data_size / (1024.0 * 1024.0));
    rx_prune_dataset_caches(seed, seed_len, 0);
    return 1;
}

#endif
