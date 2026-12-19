/**
 * @file sys_wal.h
 * @brief Checksummed Write-Ahead Logging (WAL) Engine for Power-Safe Persistence.
 * @version 1.0.0
 *
 * Designed for 24/7 battery-less AC mains operation. Provides append-only,
 * crash-resilient transactional logging with CRC-32 and Fletcher-32 checksums,
 * 8-byte record alignment, and automatic recovery with torn-write excision.
 */

#ifndef SYS_WAL_H
#define SYS_WAL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WAL_FILE_MAGIC 0x57414C31U /* "WAL1" */
#define WAL_REC_MAGIC  0x52454331U /* "REC1" */
#define WAL_VERSION    1U
#define WAL_MAX_PAYLOAD_SIZE (16U * 1024U * 1024U) /* 16 MiB max payload per record */

typedef enum {
    WAL_OK                     =  0,
    WAL_ERR_INVALID_PARAM      = -1,
    WAL_ERR_IO                 = -2,
    WAL_ERR_CORRUPT_HEADER     = -3,
    WAL_ERR_CORRUPT_RECORD     = -4,
    WAL_ERR_PAYLOAD_TOO_LARGE  = -5,
    WAL_ERR_TORN_RECORD        = -6,
    WAL_ERR_CHECKSUM_MISMATCH  = -7
} WalStatus;

typedef enum {
    WAL_REC_DATA        = 1, /* Data payload record */
    WAL_REC_CHECKPOINT  = 2, /* Checkpoint snapshot marker */
    WAL_REC_TXN_BEGIN   = 3, /* Multi-record transaction start */
    WAL_REC_TXN_COMMIT  = 4, /* Multi-record transaction commit */
    WAL_REC_TXN_ABORT   = 5  /* Multi-record transaction abort */
} WalRecordType;

typedef enum {
    WAL_FLAG_NONE       = 0x0000,
    WAL_FLAG_FLETCHER   = 0x0001, /* Use Fletcher-32 instead of CRC-32 */
    WAL_FLAG_SYNC       = 0x0002  /* Force synchronous fdatasync after this record */
} WalFlags;

#pragma pack(push, 1)
/**
 * @struct WalFileHeader
 * @brief 32-byte header at the beginning of every WAL file.
 */
typedef struct {
    uint32_t magic;            /* WAL_FILE_MAGIC */
    uint16_t version;          /* WAL_VERSION */
    uint16_t record_align;     /* 8-byte record alignment */
    uint64_t created_epoch_us; /* Microsecond epoch timestamp */
    uint64_t checkpoint_lsn;   /* LSN of last committed checkpoint */
    uint32_t header_crc32;     /* CRC-32 of first 24 bytes */
    uint32_t reserved;         /* Padding to 32 bytes */
} WalFileHeader;

/**
 * @struct WalRecordHeader
 * @brief 40-byte header preceding every logged record.
 */
typedef struct {
    uint32_t magic;            /* WAL_REC_MAGIC */
    uint16_t rec_type;         /* WalRecordType */
    uint16_t flags;            /* WalFlags */
    uint64_t lsn;              /* Strictly monotonic Log Sequence Number */
    uint64_t timestamp_us;     /* Microsecond epoch timestamp */
    uint32_t payload_len;      /* Length of payload in bytes */
    uint32_t checksum;         /* CRC-32 or Fletcher-32 of payload */
    uint32_t header_crc;       /* CRC-32 of preceding header fields */
    uint32_t reserved;         /* Padding to 40 bytes */
} WalRecordHeader;
#pragma pack(pop)

typedef struct Wal Wal;

/**
 * @struct WalConfig
 * @brief WAL runtime configuration options.
 */
typedef struct {
    uint32_t flags;            /* Default WalFlags */
    bool     auto_sync;        /* Call fdatasync after every append */
} WalConfig;

/**
 * @struct WalRecoveryStats
 * @brief Diagnostics emitted by crash recovery engine.
 */
typedef struct {
    uint64_t valid_records_count;
    uint64_t last_valid_lsn;
    uint64_t torn_records_count;
    uint64_t truncated_bytes;
    bool     recovered_cleanly;
} WalRecoveryStats;

/**
 * @brief Callback invoked for each valid record during WAL crash recovery.
 *
 * @param user_data Caller context pointer.
 * @param hdr Record header descriptor.
 * @param payload Record payload bytes (or NULL if payload_len is 0).
 * @return 0 to continue replay, non-zero to halt recovery with error.
 */
typedef int (*WalRecoveryCallback)(void *user_data, const WalRecordHeader *hdr, const void *payload);

/* Checksum functions */
uint32_t wal_crc32(const void *data, size_t len);
uint32_t wal_fletcher32(const void *data, size_t len);

/* WAL Lifecycle API */
int wal_create(const char *path, const WalConfig *cfg, Wal **out_wal);
int wal_open(const char *path, const WalConfig *cfg, Wal **out_wal);
int wal_append(Wal *wal, WalRecordType type, uint16_t flags, const void *payload, uint32_t len, uint64_t *out_lsn);
int wal_flush(Wal *wal);
int wal_close(Wal *wal);

uint64_t wal_get_last_lsn(const Wal *wal);
uint64_t wal_get_checkpoint_lsn(const Wal *wal);

/**
 * @brief Crash recovery routine. Inspects WAL, replays valid records, and truncates torn records.
 *
 * @param path Path to WAL file on disk.
 * @param cb Replay callback invoked for each valid record.
 * @param user_data Caller context passed to callback.
 * @param out_stats Diagnostic output statistics.
 * @return WAL_OK on success, negative error code on unrecoverable I/O failure.
 */
int wal_recover(const char *path, WalRecoveryCallback cb, void *user_data, WalRecoveryStats *out_stats);

/**
 * @brief Checkpoint compaction: updates checkpoint_lsn in header and truncates all records.
 *
 * @param wal WAL handle.
 * @param checkpoint_lsn LSN up to which state has been safely persisted.
 * @return WAL_OK on success, negative error code on failure.
 */
int wal_checkpoint_truncate(Wal *wal, uint64_t checkpoint_lsn);

#ifdef __cplusplus
}
#endif

#endif /* SYS_WAL_H */
