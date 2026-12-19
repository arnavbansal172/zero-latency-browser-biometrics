/**
 * @file sys_wal.c
 * @brief Checksummed Write-Ahead Logging (WAL) Engine Implementation.
 * @version 1.0.0
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "sys_wal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <time.h>
#include <errno.h>
#include <limits.h>

struct Wal {
    int         fd;
    uint64_t    current_lsn;
    uint64_t    checkpoint_lsn;
    WalConfig   config;
    char        path[PATH_MAX];
};

/* ========================================================================= */
/* Checksums: IEEE 802.3 CRC-32 & Fletcher-32                                */
/* ========================================================================= */

static const uint32_t crc32_tab[256] = {
    0x00000000U, 0x77073096U, 0xEE0E612CU, 0x990951BAU, 0x076DC419U, 0x706AF48FU,
    0xE963A535U, 0x9E6495A3U, 0x0EDB8832U, 0x79DCB8A4U, 0xE0D5E91EU, 0x97D2D988U,
    0x09B64C2BU, 0x7EB17CBDU, 0xE7B82D07U, 0x90BF1D91U, 0x1DB71064U, 0x6AB020F2U,
    0xF3B97148U, 0x84BE41DEU, 0x1ADAD47DU, 0x6DDDE4EBU, 0xF4D4B551U, 0x83D385C7U,
    0x136C9856U, 0x646BA8C0U, 0xFD62F97AU, 0x8A65C9ECU, 0x14015C4FU, 0x63066CD9U,
    0xFA0F3D63U, 0x8D080DF5U, 0x3B6E20C8U, 0x4C69105EU, 0xD56041E4U, 0xA2677172U,
    0x3C03E4D1U, 0x4B04D447U, 0xD20D85FDU, 0xA50AB56BU, 0x35B5A8FAU, 0x42B2986CU,
    0xDBBBC9D6U, 0xACBCF940U, 0x32D86CE3U, 0x45DF5C75U, 0xDCD60DCFU, 0xABD13D59U,
    0x26D930ACU, 0x51DE003AU, 0xC8D75180U, 0xBFD06116U, 0x21B4F4B5U, 0x56B3C423U,
    0xCFBA9599U, 0xB8BDA50FU, 0x2802B89EU, 0x5F058808U, 0xC60CD9B2U, 0xB10BE924U,
    0x2F6F7C87U, 0x58684C11U, 0xC1611DABU, 0xB6662D3DU, 0x76DC4190U, 0x01DB7106U,
    0x98D220BCU, 0xEFD5102AU, 0x71B18589U, 0x06B6B51FU, 0x9FBFE4A5U, 0xE8B8D433U,
    0x7807C9A2U, 0x0F00F934U, 0x9609A88EU, 0xE10E9818U, 0x7F6A0DBBU, 0x086D3D2DU,
    0x91646C97U, 0xE6635C01U, 0x6B6B51F4U, 0x1C6C6162U, 0x856530D8U, 0xF262004EU,
    0x6C0695EDU, 0x1B01A57BU, 0x8208F4C1U, 0xF50FC457U, 0x65B0D9C6U, 0x12B7E950U,
    0x8BBEB8EAU, 0xFCB9887CU, 0x62DD1DDFU, 0x15DA2D49U, 0x8CD37CF3U, 0xFBD44C65U,
    0x4DB26158U, 0x3AB551CEU, 0xA3BC0074U, 0xD4BB30E2U, 0x4ADFA541U, 0x3DD895D7U,
    0xA4D1C46DU, 0xD3D6F4FBU, 0x4369E96AU, 0x346ED9FCU, 0xAD678846U, 0xDA60B8D0U,
    0x44042D73U, 0x33031DE5U, 0xAA0A4C5FU, 0xDD0D7CC9U, 0x5005713CU, 0x270241AAU,
    0xBE0B1010U, 0xC90C2086U, 0x5768B525U, 0x206F85B3U, 0xB966D409U, 0xCE61E49FU,
    0x5EDEF90EU, 0x29D9C998U, 0xB0D09822U, 0xC7D7A8B4U, 0x59B33D17U, 0x2EB40D81U,
    0xB7BD5C3BU, 0xC0BA6CADU, 0xEDB88320U, 0x9ABFB3B6U, 0x03B6E20CU, 0x74B1D29AU,
    0xEAD54739U, 0x9DD277AFU, 0x04DB2615U, 0x73DC1683U, 0xE3630B12U, 0x94643B84U,
    0x0D6D6A3EU, 0x7A6A5AA8U, 0xE40ECF0BU, 0x9309FF9DU, 0x0A00AE27U, 0x7D079EB1U,
    0xF00F9344U, 0x8708A3D2U, 0x1E01F268U, 0x6906C2FEU, 0xF762575DU, 0x806567CBU,
    0x196C3671U, 0x6E6B06E7U, 0xFED41B76U, 0x89D32BE0U, 0x10DA7A5AU, 0x67DD4ACCU,
    0xF9B9DF6FU, 0x8EBEEFF9U, 0x17B7BE43U, 0x60B08ED5U, 0xD6D6A3E8U, 0xA1D1937EU,
    0x38D8C2C4U, 0x4FDFF252U, 0xD1BB67F1U, 0xA6BC5767U, 0x3FB506DDU, 0x48B2364BU,
    0xD80D2BDAU, 0xAF0A1B4CU, 0x36034AF6U, 0x41047A60U, 0xDF60EFC3U, 0xA867DF55U,
    0x316E8EEFU, 0x4669BE79U, 0xCB61B38CU, 0xBC66831AU, 0x256FD2A0U, 0x5268E236U,
    0xCC0C7795U, 0xBB0B4703U, 0x220216B9U, 0x5505262FU, 0xC5BA3BBEU, 0xB2BD0B28U,
    0x2BB45A92U, 0x5CB36A04U, 0xC2D7FFA7U, 0xB5D0CF31U, 0x2CD99E8BU, 0x5BDEAE1DU,
    0x9B64C2B0U, 0xEC63F226U, 0x756AA39CU, 0x026D930AU, 0x9C0906A9U, 0xEB0E363FU,
    0x72076785U, 0x05005713U, 0x95BF4A82U, 0xE2B87A14U, 0x7BB12BAEU, 0x0CB61B38U,
    0x92D28E9BU, 0xE5D5BE0DU, 0x7CDCEFB7U, 0x0BDBDF21U, 0x86D3D2D4U, 0xF1D4E242U,
    0x68DDB3F8U, 0x1FDA836EU, 0x81BE16CDU, 0xF6B9265BU, 0x6FB077E1U, 0x18B74777U,
    0x88085AE6U, 0xFF0F6A70U, 0x66063BCAU, 0x11010B5CU, 0x8F659EFFU, 0xF862AE69U,
    0x616BFFD3U, 0x166CCF45U, 0xA00AE278U, 0xD70DD2EEU, 0x4E048354U, 0x3903B3C2U,
    0xA7672661U, 0xD06016F7U, 0x4969474DU, 0x3E6E77DBU, 0xAED16A4AU, 0xD9D65ADCU,
    0x40DF0B66U, 0x37D83BF0U, 0xA9BCAE53U, 0xDEBB9EC5U, 0x47B2CF7FU, 0x30B5FFE9U,
    0xBDBDF21CU, 0xCABAC28AU, 0x53B39330U, 0x24B4A3A6U, 0xBAD03605U, 0xCDD70693U,
    0x54DE5729U, 0x23D967BFU, 0xB3667A2EU, 0xC4614AB8U, 0x5D681B02U, 0x2A6F2B94U,
    0xB40BBE37U, 0xC30C8EA1U, 0x5A05DF1BU, 0x2D02EF8DU
};

uint32_t wal_crc32(const void *data, size_t len) {
    if (!data && len > 0) return 0;
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; ++i) {
        crc = (crc >> 8) ^ crc32_tab[(crc ^ p[i]) & 0xFFU];
    }
    return crc ^ 0xFFFFFFFFU;
}

uint32_t wal_fletcher32(const void *data, size_t len) {
    if (!data && len > 0) return 0;
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c0 = 0xFFFFU;
    uint32_t c1 = 0xFFFFU;
    size_t words = len / 2;

    while (words > 0) {
        size_t tlen = (words > 359) ? 359 : words;
        words -= tlen;
        do {
            uint16_t word;
            memcpy(&word, p, 2);
            p += 2;
            c0 += word;
            c1 += c0;
        } while (--tlen);
        c0 = (c0 & 0xFFFFU) + (c0 >> 16);
        c1 = (c1 & 0xFFFFU) + (c1 >> 16);
    }

    if (len & 1) {
        c0 += (uint16_t)*p;
        c1 += c0;
        c0 = (c0 & 0xFFFFU) + (c0 >> 16);
        c1 = (c1 & 0xFFFFU) + (c1 >> 16);
    }

    c0 = (c0 & 0xFFFFU) + (c0 >> 16);
    c1 = (c1 & 0xFFFFU) + (c1 >> 16);
    return (c1 << 16) | c0;
}

static uint64_t wal_get_timestamp_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return ((uint64_t)ts.tv_sec * 1000000ULL) + ((uint64_t)ts.tv_nsec / 1000ULL);
}

/* ========================================================================= */
/* WAL Lifecycle Operations                                                  */
/* ========================================================================= */

int wal_create(const char *path, const WalConfig *cfg, Wal **out_wal) {
    if (!path || !out_wal) {
        return WAL_ERR_INVALID_PARAM;
    }
    *out_wal = NULL;

    int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd < 0) {
        return WAL_ERR_IO;
    }

    WalFileHeader fhdr;
    memset(&fhdr, 0, sizeof(fhdr));
    fhdr.magic = WAL_FILE_MAGIC;
    fhdr.version = WAL_VERSION;
    fhdr.record_align = 8;
    fhdr.created_epoch_us = wal_get_timestamp_us();
    fhdr.checkpoint_lsn = 0;
    fhdr.header_crc32 = wal_crc32(&fhdr, 24);
    fhdr.reserved = 0;

    if (write(fd, &fhdr, sizeof(fhdr)) != (ssize_t)sizeof(fhdr)) {
        close(fd);
        unlink(path);
        return WAL_ERR_IO;
    }

    if (fdatasync(fd) < 0) {
        close(fd);
        unlink(path);
        return WAL_ERR_IO;
    }

    Wal *wal = (Wal *)calloc(1, sizeof(Wal));
    if (!wal) {
        close(fd);
        unlink(path);
        return WAL_ERR_IO;
    }

    wal->fd = fd;
    wal->current_lsn = 0;
    wal->checkpoint_lsn = 0;
    if (cfg) {
        wal->config = *cfg;
    }
    strncpy(wal->path, path, sizeof(wal->path) - 1);

    *out_wal = wal;
    return WAL_OK;
}

int wal_open(const char *path, const WalConfig *cfg, Wal **out_wal) {
    if (!path || !out_wal) {
        return WAL_ERR_INVALID_PARAM;
    }
    *out_wal = NULL;

    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        return WAL_ERR_IO;
    }

    WalFileHeader fhdr;
    ssize_t n = read(fd, &fhdr, sizeof(fhdr));
    if (n != (ssize_t)sizeof(fhdr)) {
        close(fd);
        return WAL_ERR_CORRUPT_HEADER;
    }

    if (fhdr.magic != WAL_FILE_MAGIC || wal_crc32(&fhdr, 24) != fhdr.header_crc32) {
        close(fd);
        return WAL_ERR_CORRUPT_HEADER;
    }

    struct stat st;
    if (fstat(fd, &st) < 0) {
        close(fd);
        return WAL_ERR_IO;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return WAL_ERR_INVALID_PARAM;
    }

    uint64_t max_lsn = fhdr.checkpoint_lsn;
    off_t valid_offset = (off_t)sizeof(WalFileHeader);

    /* Scan existing records to locate tail and highest valid LSN */
    while (1) {
        WalRecordHeader rhdr;
        n = read(fd, &rhdr, sizeof(rhdr));
        if (n == 0) {
            break; /* Clean EOF */
        }
        if (n != (ssize_t)sizeof(rhdr)) {
            break;
        }

        if (rhdr.magic != WAL_REC_MAGIC) {
            break;
        }
        if (wal_crc32(&rhdr, offsetof(WalRecordHeader, header_crc)) != rhdr.header_crc) {
            break;
        }
        if (rhdr.payload_len > WAL_MAX_PAYLOAD_SIZE) {
            break;
        }

        /* Seek past payload and 8-byte alignment padding */
        size_t pad = (8 - (rhdr.payload_len % 8)) % 8;
        off_t advance = (off_t)rhdr.payload_len + (off_t)pad;
        off_t curr = lseek(fd, 0, SEEK_CUR);
        if (curr == (off_t)-1 || curr > st.st_size || advance > st.st_size - curr) {
            break; /* Incomplete or torn payload at tail */
        }
        if (lseek(fd, advance, SEEK_CUR) == (off_t)-1) {
            break;
        }

        if (rhdr.lsn > max_lsn) {
            max_lsn = rhdr.lsn;
        }
        valid_offset = lseek(fd, 0, SEEK_CUR);
    }

    /* Position descriptor to write at the end of valid log */
    if (lseek(fd, valid_offset, SEEK_SET) == (off_t)-1) {
        close(fd);
        return WAL_ERR_IO;
    }

    Wal *wal = (Wal *)calloc(1, sizeof(Wal));
    if (!wal) {
        close(fd);
        return WAL_ERR_IO;
    }

    wal->fd = fd;
    wal->current_lsn = max_lsn;
    wal->checkpoint_lsn = fhdr.checkpoint_lsn;
    if (cfg) {
        wal->config = *cfg;
    }
    strncpy(wal->path, path, sizeof(wal->path) - 1);

    *out_wal = wal;
    return WAL_OK;
}

int wal_append(Wal *wal, WalRecordType type, uint16_t flags, const void *payload, uint32_t len, uint64_t *out_lsn) {
    if (!wal || wal->fd < 0 || (len > 0 && !payload)) {
        return WAL_ERR_INVALID_PARAM;
    }
    if (len > WAL_MAX_PAYLOAD_SIZE) {
        return WAL_ERR_PAYLOAD_TOO_LARGE;
    }

    wal->current_lsn++;

    WalRecordHeader rhdr;
    memset(&rhdr, 0, sizeof(rhdr));
    rhdr.magic = WAL_REC_MAGIC;
    rhdr.rec_type = (uint16_t)type;
    rhdr.flags = flags;
    rhdr.lsn = wal->current_lsn;
    rhdr.timestamp_us = wal_get_timestamp_us();
    rhdr.payload_len = len;

    if (len > 0) {
        rhdr.checksum = (flags & WAL_FLAG_FLETCHER)
            ? wal_fletcher32(payload, len)
            : wal_crc32(payload, len);
    } else {
        rhdr.checksum = 0;
    }

    rhdr.header_crc = wal_crc32(&rhdr, offsetof(WalRecordHeader, header_crc));
    rhdr.reserved = 0;

    /* Write 40-byte record header */
    if (write(wal->fd, &rhdr, sizeof(rhdr)) != (ssize_t)sizeof(rhdr)) {
        return WAL_ERR_IO;
    }

    /* Write payload bytes */
    if (len > 0) {
        size_t written = 0;
        const uint8_t *ptr = (const uint8_t *)payload;
        while (written < len) {
            ssize_t n = write(wal->fd, ptr + written, len - written);
            if (n < 0) {
                if (errno == EINTR) continue;
                return WAL_ERR_IO;
            }
            written += (size_t)n;
        }
    }

    /* Write 8-byte alignment padding */
    size_t pad = (8 - (len % 8)) % 8;
    if (pad > 0) {
        static const uint8_t zeroes[8] = {0};
        if (write(wal->fd, zeroes, pad) != (ssize_t)pad) {
            return WAL_ERR_IO;
        }
    }

    if (wal->config.auto_sync || (flags & WAL_FLAG_SYNC)) {
        if (fdatasync(wal->fd) < 0) {
            return WAL_ERR_IO;
        }
    }

    if (out_lsn) {
        *out_lsn = wal->current_lsn;
    }

    return WAL_OK;
}

int wal_flush(Wal *wal) {
    if (!wal || wal->fd < 0) {
        return WAL_ERR_INVALID_PARAM;
    }
    if (fdatasync(wal->fd) < 0) {
        return WAL_ERR_IO;
    }
    return WAL_OK;
}

int wal_close(Wal *wal) {
    if (!wal) {
        return WAL_ERR_INVALID_PARAM;
    }
    if (wal->fd >= 0) {
        (void)fdatasync(wal->fd);
        close(wal->fd);
        wal->fd = -1;
    }
    free(wal);
    return WAL_OK;
}

uint64_t wal_get_last_lsn(const Wal *wal) {
    return wal ? wal->current_lsn : 0;
}

uint64_t wal_get_checkpoint_lsn(const Wal *wal) {
    return wal ? wal->checkpoint_lsn : 0;
}

/* ========================================================================= */
/* Crash Recovery Routine                                                    */
/* ========================================================================= */

int wal_recover(const char *path, WalRecoveryCallback cb, void *user_data, WalRecoveryStats *out_stats) {
    if (!path || !out_stats) {
        return WAL_ERR_INVALID_PARAM;
    }
    memset(out_stats, 0, sizeof(*out_stats));

    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        return WAL_ERR_IO;
    }

    WalFileHeader fhdr;
    ssize_t n = read(fd, &fhdr, sizeof(fhdr));
    if (n != (ssize_t)sizeof(fhdr)) {
        close(fd);
        return WAL_ERR_CORRUPT_HEADER;
    }

    if (fhdr.magic != WAL_FILE_MAGIC || wal_crc32(&fhdr, 24) != fhdr.header_crc32) {
        close(fd);
        return WAL_ERR_CORRUPT_HEADER;
    }

    out_stats->last_valid_lsn = fhdr.checkpoint_lsn;
    off_t last_valid_offset = (off_t)sizeof(WalFileHeader);
    bool torn_detected = false;

    while (1) {
        WalRecordHeader rhdr;
        n = read(fd, &rhdr, sizeof(rhdr));
        if (n == 0) {
            /* Clean EOF encountered */
            break;
        }
        if (n < (ssize_t)sizeof(rhdr)) {
            torn_detected = true;
            break;
        }

        if (rhdr.magic != WAL_REC_MAGIC) {
            torn_detected = true;
            break;
        }

        if (wal_crc32(&rhdr, offsetof(WalRecordHeader, header_crc)) != rhdr.header_crc) {
            torn_detected = true;
            break;
        }

        if (rhdr.payload_len > WAL_MAX_PAYLOAD_SIZE) {
            torn_detected = true;
            break;
        }

        /* Read payload */
        uint8_t static_buf[65536];
        uint8_t *payload_buf = static_buf;
        bool allocated = false;
        if (rhdr.payload_len > sizeof(static_buf)) {
            payload_buf = (uint8_t *)malloc(rhdr.payload_len);
            if (!payload_buf) {
                torn_detected = true;
                break;
            }
            allocated = true;
        }

        if (rhdr.payload_len > 0) {
            size_t total_read = 0;
            bool read_failed = false;
            while (total_read < rhdr.payload_len) {
                ssize_t pr = read(fd, payload_buf + total_read, rhdr.payload_len - total_read);
                if (pr <= 0) {
                    if (pr < 0 && errno == EINTR) continue;
                    read_failed = true;
                    break;
                }
                total_read += (size_t)pr;
            }
            if (read_failed) {
                if (allocated) free(payload_buf);
                torn_detected = true;
                break;
            }
        }

        /* Verify payload checksum */
        uint32_t computed_csum = 0;
        if (rhdr.payload_len > 0) {
            computed_csum = (rhdr.flags & WAL_FLAG_FLETCHER)
                ? wal_fletcher32(payload_buf, rhdr.payload_len)
                : wal_crc32(payload_buf, rhdr.payload_len);
        }
        if (computed_csum != rhdr.checksum) {
            if (allocated) free(payload_buf);
            torn_detected = true;
            break;
        }

        /* Skip alignment padding */
        size_t pad = (8 - (rhdr.payload_len % 8)) % 8;
        if (pad > 0) {
            uint8_t pad_buf[8];
            ssize_t pad_r = read(fd, pad_buf, pad);
            if (pad_r != (ssize_t)pad) {
                if (allocated) free(payload_buf);
                torn_detected = true;
                break;
            }
        }

        /* Valid record confirmed - dispatch to recovery callback */
        if (cb) {
            int cb_rc = cb(user_data, &rhdr, (rhdr.payload_len > 0) ? payload_buf : NULL);
            if (cb_rc != 0) {
                if (allocated) free(payload_buf);
                close(fd);
                return cb_rc;
            }
        }

        if (allocated) free(payload_buf);

        out_stats->valid_records_count++;
        out_stats->last_valid_lsn = rhdr.lsn;
        last_valid_offset = lseek(fd, 0, SEEK_CUR);
    }

    if (torn_detected) {
        off_t end_offset = lseek(fd, 0, SEEK_END);
        out_stats->torn_records_count = 1;
        out_stats->truncated_bytes = (uint64_t)(end_offset - last_valid_offset);
        if (ftruncate(fd, last_valid_offset) < 0) {
            close(fd);
            return WAL_ERR_IO;
        }
        (void)fdatasync(fd);
    }

    out_stats->recovered_cleanly = true;
    close(fd);
    return WAL_OK;
}

int wal_checkpoint_truncate(Wal *wal, uint64_t checkpoint_lsn) {
    if (!wal || wal->fd < 0) {
        return WAL_ERR_INVALID_PARAM;
    }

    WalFileHeader fhdr;
    memset(&fhdr, 0, sizeof(fhdr));
    fhdr.magic = WAL_FILE_MAGIC;
    fhdr.version = WAL_VERSION;
    fhdr.record_align = 8;
    fhdr.created_epoch_us = wal_get_timestamp_us();
    fhdr.checkpoint_lsn = checkpoint_lsn;
    fhdr.header_crc32 = wal_crc32(&fhdr, 24);
    fhdr.reserved = 0;

    if (pwrite(wal->fd, &fhdr, sizeof(fhdr), 0) != (ssize_t)sizeof(fhdr)) {
        return WAL_ERR_IO;
    }

    if (ftruncate(wal->fd, sizeof(WalFileHeader)) < 0) {
        return WAL_ERR_IO;
    }

    if (lseek(wal->fd, (off_t)sizeof(WalFileHeader), SEEK_SET) == (off_t)-1) {
        return WAL_ERR_IO;
    }

    if (fdatasync(wal->fd) < 0) {
        return WAL_ERR_IO;
    }

    wal->checkpoint_lsn = checkpoint_lsn;
    wal->current_lsn = checkpoint_lsn;
    return WAL_OK;
}
