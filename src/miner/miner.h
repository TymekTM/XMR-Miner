#pragma once

#include "common/osdep.h"

typedef struct miner_ctx miner_ctx_t;
typedef struct stratum_ctx stratum_ctx_t;

miner_ctx_t *miner_create(int num_threads, int huge_pages, int physical_cores,
                          int mode, double power_limit, stratum_ctx_t *stratum);
void miner_destroy(miner_ctx_t *ctx);
int miner_start(miner_ctx_t *ctx, const uint8_t *initial_seed, int initial_seed_len);
void miner_stop(miner_ctx_t *ctx);
void miner_reinit_cache(miner_ctx_t *ctx, const uint8_t *seed, int seed_len);
void *miner_get_vm(miner_ctx_t *ctx, int worker_id);
void *miner_get_vm2(miner_ctx_t *ctx, int worker_id);
void miner_recreate_vms(miner_ctx_t *ctx, int rx_flags);
void miner_report_performance(miner_ctx_t *ctx);
void miner_set_lanes(miner_ctx_t *ctx, int lanes);
void miner_set_efficiency(miner_ctx_t *ctx, int efficiency, int eco_qos);
void *miner_get_cache(miner_ctx_t *ctx);
void *miner_get_dataset(miner_ctx_t *ctx);
void miner_check_pause(miner_ctx_t *ctx);
void miner_check_worker_pause(miner_ctx_t *ctx, void *worker_ptr);
int  miner_is_worker_paused(miner_ctx_t *ctx, void *worker_ptr);
const volatile long *miner_get_worker_abort_flag(miner_ctx_t *ctx, void *worker_ptr);
void miner_set_yield_state(miner_ctx_t *ctx, int yield_state, const char *reason);
void miner_update_yield_reason(miner_ctx_t *ctx, const char *reason);
int  miner_get_yield_state(miner_ctx_t *ctx);
void miner_get_live_stats(miner_ctx_t *ctx, double *hashrate_out, double *watts_out);
int  miner_is_dataset_released(miner_ctx_t *ctx);
long miner_get_dataset_gen(miner_ctx_t *ctx);
int  miner_release_dataset(miner_ctx_t *ctx, const char *reason);
int  miner_restore_dataset(miner_ctx_t *ctx);
int  miner_prefetch_dataset_if_trimmed(miner_ctx_t *ctx, uint64_t avail_ram_mb, uint64_t ram_pause_mb);
