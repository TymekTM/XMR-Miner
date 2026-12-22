#include "worker.h"
#include "miner.h"
#include "blob.h"
#include "pool_utils.h"
#include "stratum/stratum.h"
#include "crypto/randomx/randomx.h"
#include "crypto/keccak/keccak.h"
#include "common/log.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <windows.h>

/* Submit one share found by the multi-lane path (V1 only, no commitment). */
static void worker_submit_lane_share(worker_t *w, const char *job_id, int is_monero_proto,
                                     uint32_t share_nonce, const uint8_t hash[32],
                                     int en2_size_bytes, const char *ntime,
                                     uint64_t *total_shares) {
    char nonce_hex[16];
    char result_hex[65];
    format_nonce_hex(share_nonce, is_monero_proto, nonce_hex, sizeof(nonce_hex));
    hex_encode(hash, 32, result_hex);
    LOG_INFO("[W%d] SHARE! nonce=%s hash=%s", w->id, nonce_hex, result_hex);
    (*total_shares)++;
    if (is_monero_proto) {
        w->extranonce2_counter++;
        stratum_submit_share(w->stratum, job_id, nonce_hex, result_hex, NULL, NULL, NULL);
    } else {
        char en2_hex[32];
        int en2_size = en2_size_bytes * 2;
        if (en2_size > 30) en2_size = 30;
        for (int i = en2_size - 1; i >= 0; i--) {
            int nibble = (int)(w->extranonce2_counter >> (i * 4)) & 0xf;
            en2_hex[en2_size - 1 - i] = "0123456789abcdef"[nibble];
        }
        en2_hex[en2_size] = '\0';
        w->extranonce2_counter++;
        stratum_submit_share(w->stratum, job_id, nonce_hex, result_hex, en2_hex, ntime, NULL);
    }
}

void worker_run(worker_t *w) {
    rx_vm *vm = (rx_vm *)w->vm;
    rx_vm *vm2 = (rx_vm *)w->vm2;
    stratum_ctx_t *stratum = w->stratum;
    miner_ctx_t *miner = w->miner;

    LOG_INFO("[W%d] Started", w->id);
    w->start_time = GetTickCount64();

    uint8_t blob[BLOB_MAX_SIZE];
    int blob_len = 0;
    uint32_t nonce = 0;
    int nonce_off = 39;
    char current_job_id[128] = {0};
    uint64_t current_target = 0;
    int got_job = 0;
    char current_seed[65] = {0};
    strncpy(current_seed, w->initial_seed, sizeof(current_seed) - 1);
    int is_monero_proto = 0;
    char saved_ntime[64] = {0};
    int saved_en2_size = 4;

    uint64_t last_report_hashes = 0;
    uint64_t last_report_time = 0;
    uint64_t total_shares = 0;
    uint64_t local_hashes = w->hashes;
    uint32_t local_loop_count = w->loop_count;

    stratum_job_t job_copy;
    memset(&job_copy, 0, sizeof(job_copy));
    uint64_t job_generation = 0;

    /* multi-lane state: K hashes per thread through one interleaved JIT */
    rx_vm_group *grp = NULL;
    int grp_flags = -1;
    long grp_dataset_gen = -1;
    pool_lane_state lane_state;
    memset(&lane_state, 0, sizeof(lane_state));
    if (w->lanes > POOL_MAX_LANES) w->lanes = POOL_MAX_LANES;

    while (!w->should_stop) {
        miner_check_worker_pause(miner, w);
        if (w->should_stop) break;
        if (grp && grp_dataset_gen != miner_get_dataset_gen(miner)) {
            rx_destroy_vm_group(grp);
            grp = NULL;
            grp_dataset_gen = -1;
            w->batch_active = 0;
        }
        {
            rx_vm *refreshed = (rx_vm *)w->vm;
            if (refreshed != vm) {
                vm = refreshed;
            }
            rx_vm *refreshed2 = (rx_vm *)w->vm2;
            if (refreshed2 != vm2) {
                vm2 = refreshed2;
            }
        }
        if (!vm && w->lanes <= 1) { Sleep(10); continue; }

        uint64_t latest_generation = stratum_get_job_generation(stratum);
        int job_changed = 0;
        if (latest_generation != job_generation) {
            stratum_free_job_copy(&job_copy);
            job_generation = stratum_copy_job(stratum, &job_copy);
            job_changed = 1;
        }
        stratum_job_t *job = &job_copy;
        if (!job_changed)
            goto job_ready;

        int proto = stratum_get_protocol(stratum);

        if (!job || !job->job_id) {
            Sleep(100);
            continue;
        }

        if (proto == STRATUM_PROTO_MONERO) {
            if (!job->blob || !job->blob[0]) { Sleep(100); continue; }
        } else {
            if (!job->prev_hash || !job->coinb1 || !job->coinb2) { Sleep(100); continue; }
        }

        if (job->target_u64 == 0 && job->difficulty > 0) {
            if (job->difficulty >= 1.0)
                job->target_u64 = (uint64_t)(4294967296.0 / job->difficulty);
            else
                job->target_u64 = 0xFFFFFFFF;
        }
        if (job->target_u64 == 0) { Sleep(100); continue; }
        current_target = job->target_u64;

        if (job->seed_hash && job->seed_hash[0] &&
            strcmp(job->seed_hash, current_seed) != 0) {
            strncpy(current_seed, job->seed_hash, sizeof(current_seed) - 1);

            uint8_t seed_bytes[32];
            if (hex_decode_seed(job->seed_hash, seed_bytes) == 0) {
                LOG_INFO("[W%d] Seed changed: %s - reinitializing cache...", w->id, job->seed_hash);
                miner_reinit_cache(miner, seed_bytes, 32);
                vm = (rx_vm *)miner_get_vm(miner, w->id);
                w->vm = vm;
                if (!vm && w->lanes <= 1) {
                    LOG_ERR("[W%d] No VM after reinit", w->id);
                    Sleep(1000);
                    continue;
                }
            } else {
                LOG_WARN("[W%d] Invalid seed_hash: %s", w->id, job->seed_hash);
            }
            got_job = 0;
            w->batch_active = 0;
        }

        if (strcmp(job->job_id, current_job_id) != 0) {
            is_monero_proto = (proto == STRATUM_PROTO_MONERO);

            int new_rx_flags = algo_to_rx_flags(job->algo);
            if (new_rx_flags != w->current_rx_flags) {
                LOG_INFO("[W%d] Algo changed: %s -> flags=0x%x (was 0x%x), recreating VM...",
                         w->id, job->algo ? job->algo : "(none)", new_rx_flags, w->current_rx_flags);
                w->current_rx_flags = new_rx_flags;
                strncpy(w->current_algo, job->algo ? job->algo : "", sizeof(w->current_algo) - 1);
                if (w->id == 0) {
                    miner_recreate_vms(miner, new_rx_flags);
                }
                Sleep(100);
                vm = (rx_vm *)miner_get_vm(miner, w->id);
                w->vm = vm;
                if (w->use_dual) {
                    vm2 = (rx_vm *)miner_get_vm2(miner, w->id);
                    w->vm2 = vm2;
                }
            }

            if (is_monero_proto) {
                int hex_len = (int)strlen(job->blob);
                blob_len = hex_len / 2;
                if (blob_len > BLOB_MAX_SIZE) blob_len = BLOB_MAX_SIZE;
                hex_decode(job->blob, blob, blob_len);
                nonce_off = get_monero_nonce_offset(blob, blob_len);
                if (nonce_off < 0 || nonce_off + 4 > blob_len) {
                    LOG_ERR("[W%d] Bad blob format: len=%d nonce_off=%d", w->id, blob_len, nonce_off);
                    Sleep(500);
                    continue;
                }
                nonce = *(uint32_t *)(blob + nonce_off);
                nonce += w->nonce_offset;
                LOG_DEBUG("[W%d] nonce_off=%d blob_len=%d", w->id, nonce_off, blob_len);
            } else {
                char *safe_id = _strdup(job->job_id);
                char *safe_coinb1 = _strdup(job->coinb1);
                char *safe_coinb2 = _strdup(job->coinb2);
                char *safe_en1 = _strdup(job->extranonce1 ? job->extranonce1 : "");
                char *safe_prev = _strdup(job->prev_hash);
                char *safe_ntime = _strdup(job->ntime_hex ? job->ntime_hex : "");
                char *safe_version = _strdup(job->version_hex ? job->version_hex : "");

                if (!safe_id || !safe_coinb1 || !safe_coinb2) {
                    free(safe_id); free(safe_coinb1); free(safe_coinb2);
                    free(safe_en1); free(safe_prev); free(safe_ntime); free(safe_version);
                    Sleep(100);
                    continue;
                }

                stratum_job_t safe_job;
                memset(&safe_job, 0, sizeof(safe_job));
                safe_job.job_id = safe_id;
                safe_job.coinb1 = safe_coinb1;
                safe_job.coinb2 = safe_coinb2;
                safe_job.extranonce1 = safe_en1;
                safe_job.prev_hash = safe_prev;
                safe_job.ntime_hex = safe_ntime;
                safe_job.version_hex = safe_version;
                safe_job.extranonce2_size = job->extranonce2_size;

                if (build_hashing_blob(&safe_job, blob, 0) != 0) {
                    LOG_ERR("[W%d] Failed to build blob", w->id);
                    free(safe_id); free(safe_coinb1); free(safe_coinb2);
                    free(safe_en1); free(safe_prev); free(safe_ntime); free(safe_version);
                    Sleep(500);
                    continue;
                }
                blob_len = 76;
                nonce_off = get_monero_nonce_offset(blob, blob_len);
                if (nonce_off < 0 || nonce_off + 4 > blob_len) {
                    LOG_ERR("[W%d] Bad blob format: len=%d nonce_off=%d", w->id, blob_len, nonce_off);
                    free(safe_id); free(safe_coinb1); free(safe_coinb2);
                    free(safe_en1); free(safe_prev); free(safe_ntime); free(safe_version);
                    Sleep(500);
                    continue;
                }
                nonce = w->nonce_offset;
                saved_en2_size = job->extranonce2_size;
                strncpy(saved_ntime, safe_ntime, sizeof(saved_ntime) - 1);

                char dbg[256];
                hex_encode(blob, 76, dbg);
                LOG_DEBUG("[W%d] BLOB: %s", w->id, dbg);

                free(safe_id); free(safe_coinb1); free(safe_coinb2);
                free(safe_en1); free(safe_prev); free(safe_ntime); free(safe_version);
            }

            strncpy(current_job_id, job->job_id, sizeof(current_job_id) - 1);
            got_job = 1;
            w->batch_active = 0;

            LOG_DEBUG("[W%d] New job: %s blob_len=%d target=%016llx proto=%s",
                     w->id, current_job_id, blob_len, (unsigned long long)current_target,
                     is_monero_proto ? "Monero" : "Standard");
        }

job_ready:
        if (!got_job) { Sleep(10); continue; }

        if (local_hashes == 0) {
            LOG_DEBUG("[W%d] Starting to mine with blob_len=%d vm=%p", w->id, blob_len, w->vm);
        }

        int use_group = w->lanes > 1 && !(w->current_rx_flags & RX_FLAG_V2);
        long cur_ds_gen = miner_get_dataset_gen(miner);
        if (use_group && (!grp || grp_flags != w->current_rx_flags || grp_dataset_gen != cur_ds_gen)) {
            rx_destroy_vm_group(grp);
            grp = rx_create_vm_group(w->lanes, w->current_rx_flags,
                                     (rx_cache *)miner_get_cache(miner),
                                     (rx_dataset *)miner_get_dataset(miner));
            grp_flags = w->current_rx_flags;
            grp_dataset_gen = cur_ds_gen;
            w->batch_active = 0;
            if (grp) {
                rx_vm_set_abort_flag(rx_vm_group_vm(grp, 0), miner_get_worker_abort_flag(miner, w));
            } else {
                LOG_WARN("[W%d] Multi-lane group unavailable, using single VM", w->id);
                w->lanes = 1;
                use_group = 0;
            }
        }

        if (use_group) {
            uint32_t share_nonce[POOL_MAX_LANES];
            uint8_t lane_hash[POOL_MAX_LANES][32];
            int K = pool_lanes_hash_next(grp, &lane_state, &w->batch_active, blob,
                                         (size_t)blob_len, nonce_off, &nonce,
                                         w->nonce_stride, share_nonce, lane_hash);
            if (miner_is_worker_paused(miner, w)) {
                w->batch_active = 0;
                continue;
            }
            for (int l = 0; l < K; l++) {
                if (share_meets_target(lane_hash[l], current_target, is_monero_proto))
                    worker_submit_lane_share(w, current_job_id, is_monero_proto, share_nonce[l],
                                             lane_hash[l], saved_en2_size, saved_ntime,
                                             &total_shares);
            }
            if (K == 0) { use_group = 0; w->lanes = 1; w->batch_active = 0; }
            local_hashes += (uint64_t)K;
        } else {
        if (!vm) {
            int f = RX_FLAG_JIT | w->current_rx_flags | (!w->is_pcore ? RX_FLAG_CFROUND_GUARD : 0);
            vm = rx_create_vm(f, (rx_cache *)miner_get_cache(miner), (rx_dataset *)miner_get_dataset(miner));
            if (vm) rx_vm_set_abort_flag(vm, miner_get_worker_abort_flag(miner, w));
            w->vm = vm;
            if (!vm) { Sleep(50); continue; }
        }
        if (!w->batch_active) {
            memcpy(blob + nonce_off, &nonce, 4);
            rx_calculate_hash_first(vm, blob, (size_t)blob_len);
            w->batch_active = 1;
        }

        if (w->use_dual && vm2) {
            uint8_t blob2[BLOB_MAX_SIZE];
            memcpy(blob2, blob, (size_t)blob_len);
            uint32_t nonce2 = nonce + w->nonce_stride;
            memcpy(blob + nonce_off, &nonce, 4);
            memcpy(blob2 + nonce_off, &nonce2, 4);

            uint8_t hash1[32], hash2[32];
            rx_calculate_hash_dual(vm, vm2, blob, (size_t)blob_len, blob2, (size_t)blob_len, hash1, hash2);
            if (miner_is_worker_paused(miner, w)) {
                w->batch_active = 0;
                continue;
            }

            int ok1 = share_meets_target(hash1, current_target, is_monero_proto);
            int ok2 = share_meets_target(hash2, current_target, is_monero_proto);
            if ((local_loop_count & 0xFFFF) == 0 && w->id == 0) {
                LOG_DEBUG("[W0] sample dual: n1=%u h1=%08x n2=%u h2=%08x target=%08x",
                          nonce, read_u32_le(hash1), nonce2, read_u32_le(hash2), (uint32_t)current_target);
            }

            if (ok1 || ok2) {
                int en2_size = saved_en2_size * 2;

                if (ok1) {
                    char nonce_hex[16];
                    char result_hex[65];
                    char commit_hex[65];
                    char en2_hex[32];
                    format_nonce_hex(nonce, is_monero_proto, nonce_hex, sizeof(nonce_hex));
                    hex_encode(hash1, 32, result_hex);
                    if (is_monero_proto && (w->current_rx_flags & RX_FLAG_V2)) {
                        uint8_t commitment[32];
                        rx_calculate_commitment(blob, (size_t)blob_len, hash1, commitment);
                        hex_encode(commitment, 32, commit_hex);
                    }
                    for (int i = en2_size - 1; i >= 0; i--) {
                        int nibble = (int)(w->extranonce2_counter >> (i * 4)) & 0xf;
                        en2_hex[en2_size - 1 - i] = "0123456789abcdef"[nibble];
                    }
                    en2_hex[en2_size] = '\0';
                    w->extranonce2_counter++;
                    LOG_INFO("[W%d] SHARE! nonce=%s hash=%s", w->id, nonce_hex, result_hex);
                    total_shares++;
                    if (is_monero_proto) {
                        stratum_submit_share(stratum, current_job_id, nonce_hex, result_hex,
                                             NULL, NULL,
                                             (w->current_rx_flags & RX_FLAG_V2) ? commit_hex : NULL);
                    } else {
                        stratum_submit_share(stratum, current_job_id, nonce_hex, result_hex, en2_hex, saved_ntime, NULL);
                    }
                }

                if (ok2) {
                    char nonce_hex[16];
                    char result_hex[65];
                    char commit_hex[65];
                    char en2_hex[32];
                    format_nonce_hex(nonce2, is_monero_proto, nonce_hex, sizeof(nonce_hex));
                    hex_encode(hash2, 32, result_hex);
                    if (is_monero_proto && (w->current_rx_flags & RX_FLAG_V2)) {
                        uint8_t commitment[32];
                        rx_calculate_commitment(blob2, (size_t)blob_len, hash2, commitment);
                        hex_encode(commitment, 32, commit_hex);
                    }
                    for (int i = en2_size - 1; i >= 0; i--) {
                        int nibble = (int)(w->extranonce2_counter >> (i * 4)) & 0xf;
                        en2_hex[en2_size - 1 - i] = "0123456789abcdef"[nibble];
                    }
                    en2_hex[en2_size] = '\0';
                    w->extranonce2_counter++;
                    LOG_INFO("[W%d] SHARE! nonce=%s hash=%s", w->id, nonce_hex, result_hex);
                    total_shares++;
                    if (is_monero_proto) {
                        stratum_submit_share(stratum, current_job_id, nonce_hex, result_hex,
                                             NULL, NULL,
                                             (w->current_rx_flags & RX_FLAG_V2) ? commit_hex : NULL);
                    } else {
                        stratum_submit_share(stratum, current_job_id, nonce_hex, result_hex, en2_hex, saved_ntime, NULL);
                    }
                }
            }

            nonce += w->nonce_stride * 2;
            local_hashes += 2;
        } else {
            uint8_t hash[32];
            uint32_t share_nonce = pool_pipeline_hash_next(
                vm, blob, (size_t)blob_len, nonce_off, &nonce,
                w->nonce_stride, hash);
            if (miner_is_worker_paused(miner, w)) {
                w->batch_active = 0;
                continue;
            }
            int ok = share_meets_target(hash, current_target, is_monero_proto);

            if (ok && is_monero_proto) {
                char nonce_hex[16];
                format_nonce_hex(share_nonce, is_monero_proto, nonce_hex, sizeof(nonce_hex));
                char result_hex[65];
                hex_encode(hash, 32, result_hex);
                w->extranonce2_counter++;
                LOG_INFO("[W%d] SHARE! nonce=%s hash=%s", w->id, nonce_hex, result_hex);
                total_shares++;
                if (w->current_rx_flags & RX_FLAG_V2) {
                    uint8_t commitment[32];
                    char commit_hex[65];
                    pool_calculate_commitment(blob, (size_t)blob_len, nonce_off,
                                              share_nonce, hash, commitment);
                    hex_encode(commitment, 32, commit_hex);
                    stratum_submit_share(stratum, current_job_id, nonce_hex,
                                         result_hex, NULL, NULL, commit_hex);
                } else {
                    stratum_submit_share(stratum, current_job_id, nonce_hex,
                                         result_hex, NULL, NULL, NULL);
                }
            } else if (ok) {
                char nonce_hex[16];
                format_nonce_hex(share_nonce, is_monero_proto, nonce_hex, sizeof(nonce_hex));
                char result_hex[65];
                hex_encode(hash, 32, result_hex);
                char en2_hex[32];
                int en2_size = saved_en2_size * 2;
                for (int i = en2_size - 1; i >= 0; i--) {
                    int nibble = (int)(w->extranonce2_counter >> (i * 4)) & 0xf;
                    en2_hex[en2_size - 1 - i] = "0123456789abcdef"[nibble];
                }
                en2_hex[en2_size] = '\0';
                w->extranonce2_counter++;
                LOG_INFO("[W%d] SHARE! nonce=%s hash=%s", w->id, nonce_hex, result_hex);
                total_shares++;
                stratum_submit_share(stratum, current_job_id, nonce_hex, result_hex, en2_hex, saved_ntime, NULL);
            }

            local_hashes++;
        }
        } /* !use_group */

        local_loop_count++;

        if ((local_loop_count & 0x0F) == 0) {
            w->hashes = local_hashes;
            w->loop_count = local_loop_count;
        }
        if ((local_loop_count & 0xFF) == 0) {
            uint64_t now = GetTickCount64();
            uint64_t elapsed_ms = now - w->start_time;
            if (now - last_report_time >= 10000) {
                uint64_t delta_h = local_hashes - last_report_hashes;
                double hr = (double)delta_h / ((now - last_report_time) / 1000.0);
                double avg_hr = elapsed_ms > 0 ? (double)local_hashes / (elapsed_ms / 1000.0) : 0;
                LOG_INFO("[W%d] %llu H/s (avg %.1f) | %llu hashes | %llu shares",
                         w->id, (unsigned long long)(hr + 0.5), avg_hr,
                         local_hashes, total_shares);
                last_report_time = now;
                last_report_hashes = local_hashes;
            }
            if (w->id == 0) miner_report_performance(miner);
        }
    }

    w->hashes = local_hashes;
    w->loop_count = local_loop_count;
    u64 elapsed = (GetTickCount64() - w->start_time) / 1000;
    if (elapsed > 0) {
        LOG_INFO("[W%d] Stopped: %llu hashes in %llu s (%.1f H/s)",
             w->id, local_hashes, elapsed, (double)local_hashes / elapsed);
    }
    rx_destroy_vm_group(grp);
    stratum_free_job_copy(&job_copy);
}
