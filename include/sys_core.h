/**
 * @file sys_core.h
 * @brief Hardened Systems C Core: Zero-Heap Memory Arenas, Bounded Slices,
 *        Lock-Free Ring Buffers & Power-Safe Atomic Persistence.
 * @version 1.0.0
 *
 * Conforms strictly to C11 (ISO/IEC 9899:2011), POSIX.1-2008,
 * SEI CERT C (MEM35-C, ARR30-C, STR31-C, INT30-C, FIO-C), and MISRA C:2012.
 * Engineered for 24/7 battery-less AC mains operation on Linux x86_64.
 */

#ifndef SYS_CORE_H
#define SYS_CORE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <stdatomic.h>
#include <stdalign.h>

#ifdef __cplusplus
extern "C" {
#endif

/* System Core Status Codes */
typedef enum {
    SYS_OK                    =  0,
    SYS_ERR_INVALID_ARGUMENT  = -1,
    SYS_ERR_OUT_OF_MEMORY     = -2,
    SYS_ERR_OUT_OF_BOUNDS     = -3,
    SYS_ERR_BUFFER_TOO_SMALL  = -4,
    SYS_ERR_IO                = -5
} SysCoreStatus;

/* ========================================================================= */
/* 1. Zero-Heap Contiguous Memory Arena Allocator                           */
/* ========================================================================= */

#define ARENA_DEFAULT_ALIGNMENT 8
#define ARENA_SIMD_ALIGNMENT    64 /* AVX-512 64-byte vector alignment */

/**
 * @struct Arena
 * @brief Monotonic bump-pointer memory arena backed by caller-supplied memory pool.
 */
typedef struct {
    uint8_t *buffer;   /**< Pointer to contiguous pre-allocated memory pool */
    size_t   capacity; /**< Total pool size in bytes */
    size_t   offset;   /**< Current monotonic bump offset in bytes */
} Arena;

/**
 * @struct ArenaTemp
 * @brief Scoped scratchpad token used to rollback temporary allocations in O(1).
 */
typedef struct {
    Arena  *arena;           /**< Pointer to parent Arena */
    size_t  previous_offset; /**< Saved bump offset to restore on scope exit */
} ArenaTemp;

/**
 * @brief Initialize an Arena with caller-provided backing memory.
 *
 * @param arena Pointer to Arena structure.
 * @param buffer Contiguous memory buffer (must not be NULL if capacity > 0).
 * @param capacity Total capacity of buffer in bytes.
 */
void arena_init(Arena *arena, uint8_t *buffer, size_t capacity);

/**
 * @brief Allocate aligned memory block from the arena.
 *
 * Computes hardware physical address alignment, adds required padding, and
 * enforces integer overflow checks (INT30-C).
 *
 * @param arena Pointer to Arena.
 * @param size Requested allocation size in bytes.
 * @param alignment Power-of-two memory alignment (1, 2, 4, 8, 16, 32, 64).
 *                  Pass 0 to use ARENA_DEFAULT_ALIGNMENT (8).
 * @return Aligned pointer to allocated block, or NULL on failure / OOM.
 */
void *arena_alloc(Arena *arena, size_t size, size_t alignment);

/**
 * @brief Allocate zero-initialized aligned memory block from the arena.
 *
 * @param arena Pointer to Arena.
 * @param size Requested allocation size in bytes.
 * @param alignment Power-of-two memory alignment.
 * @return Aligned pointer to zeroed block, or NULL on failure / OOM.
 */
void *arena_alloc_zero(Arena *arena, size_t size, size_t alignment);

/**
 * @brief Begin a scratchpad memory scope.
 *
 * Captures current bump offset.
 *
 * @param arena Pointer to Arena.
 * @return Scoped ArenaTemp checkpoint token.
 */
ArenaTemp arena_temp_begin(Arena *arena);

/**
 * @brief Rewind arena bump offset to checkpoint, freeing scoped allocations.
 *
 * @param temp Checkpoint token returned by arena_temp_begin().
 */
void arena_temp_end(ArenaTemp temp);

/**
 * @brief Reset arena allocation offset to 0, reclaiming entire memory pool.
 *
 * @param arena Pointer to Arena.
 */
void arena_reset(Arena *arena);

/**
 * @brief Query remaining unallocated bytes in the arena.
 *
 * @param arena Pointer to Arena.
 * @return Unallocated byte count.
 */
size_t arena_available(const Arena *arena);

/**
 * @brief Query current allocated bytes in the arena.
 *
 * @param arena Pointer to Arena.
 * @return Allocated byte count.
 */
size_t arena_used(const Arena *arena);


/* ========================================================================= */
/* 2. Length-Prefixed Bounded ByteSlice Primitives                           */
/* ========================================================================= */

/**
 * @struct ByteSlice
 * @brief Length-prefixed non-owning borrowed slice of bytes.
 */
typedef struct {
    const uint8_t *data;   /**< Pointer to immutable byte sequence */
    size_t         length; /**< Length in bytes */
} ByteSlice;

#define BYTE_SLICE_LITERAL(s) ((ByteSlice){ .data = (const uint8_t *)(s), .length = sizeof(s) - 1 })
#define BYTE_SLICE_EMPTY      ((ByteSlice){ .data = NULL, .length = 0 })

/**
 * @brief Construct slice from raw pointer and length.
 */
ByteSlice byte_slice_from_raw(const void *data, size_t length);

/**
 * @brief Construct slice from null-terminated C string.
 */
ByteSlice byte_slice_from_cstr(const char *str);

/**
 * @brief Check if slice has length 0 or NULL data pointer.
 */
bool byte_slice_is_empty(ByteSlice slice);

/**
 * @brief Extract bounded sub-slice with strict overflow and bounds protection (ARR30-C).
 *
 * @param src Source slice.
 * @param offset Starting byte offset.
 * @param len Desired sub-slice length.
 * @param out Pointer to output ByteSlice.
 * @return SYS_OK on success, SYS_ERR_OUT_OF_BOUNDS or SYS_ERR_INVALID_ARGUMENT on failure.
 */
int byte_slice_sub(ByteSlice src, size_t offset, size_t len, ByteSlice *out);

/**
 * @brief Lexicographical comparison between two byte slices.
 *
 * @return Negative if a < b, 0 if a == b, positive if a > b.
 */
int byte_slice_compare(ByteSlice a, ByteSlice b);

/**
 * @brief Fast equality comparison between two byte slices.
 */
bool byte_slice_equals(ByteSlice a, ByteSlice b);

/**
 * @brief Constant-time equality comparison resisting timing attacks (CWE-208).
 *
 * Strict O(N) execution over length of slice without data-dependent early exits.
 */
bool byte_slice_equals_constant_time(ByteSlice a, ByteSlice b);

/**
 * @brief Check if slice begins with a specific prefix.
 */
bool byte_slice_starts_with(ByteSlice src, ByteSlice prefix);

/**
 * @brief Check if slice ends with a specific suffix.
 */
bool byte_slice_ends_with(ByteSlice src, ByteSlice suffix);

/**
 * @brief Find first occurrence of target byte in slice.
 *
 * @return Zero-based index of byte, or -1 if not found.
 */
ssize_t byte_slice_find_byte(ByteSlice src, uint8_t target);

/**
 * @brief Find first occurrence of needle slice within haystack slice.
 *
 * @return Zero-based start index of needle, or -1 if not found.
 */
ssize_t byte_slice_find_slice(ByteSlice haystack, ByteSlice needle);

/**
 * @brief Find last occurrence of target byte in slice (reverse search).
 *
 * @return Zero-based index of byte, or -1 if not found.
 */
ssize_t byte_slice_find_last_byte(ByteSlice src, uint8_t target);

/**
 * @brief Copy slice bytes into destination buffer.
 *
 * @return SYS_OK on success, SYS_ERR_BUFFER_TOO_SMALL if dest_cap < src.length.
 */
int byte_slice_copy(ByteSlice src, uint8_t *dest, size_t dest_cap);

/**
 * @brief Convert slice to null-terminated C string (STR31-C).
 *
 * Enforces dest_cap >= src.length + 1 to guarantee terminating null byte.
 *
 * @return SYS_OK on success, SYS_ERR_BUFFER_TOO_SMALL if dest_cap < src.length + 1.
 */
int byte_slice_to_cstr(ByteSlice src, char *dest, size_t dest_cap);

/**
 * @brief Duplicate slice into Arena as a null-terminated C string.
 *
 * @return Newly allocated null-terminated string, or NULL on OOM.
 */
char *byte_slice_dup_cstr(Arena *arena, ByteSlice src);

/**
 * @brief Trim leading and trailing ASCII whitespace (spaces, tabs, newlines, CR, VT, FF).
 */
ByteSlice byte_slice_trim_whitespace(ByteSlice src);

/**
 * @brief Split slice once at the first occurrence of delimiter byte.
 *
 * @param src Source slice.
 * @param delimiter Delimiter byte.
 * @param out_first Output slice receiving content before delimiter.
 * @param out_second Output slice receiving content after delimiter.
 * @return true if delimiter was found and split occurred, false otherwise.
 */
bool byte_slice_split_once(ByteSlice src, uint8_t delimiter, ByteSlice *out_first, ByteSlice *out_second);


/* ========================================================================= */
/* 3. Lock-Free Single-Producer Single-Consumer (SPSC) Ring Buffer           */
/* ========================================================================= */

#define CACHE_LINE_SIZE 64

/**
 * @struct RingBuffer
 * @brief Cache-line aligned, lock-free SPSC circular ring buffer.
 *
 * Eliminates cross-core false sharing between producer and consumer domains.
 */
typedef struct {
    /* Producer cache line (64 bytes) */
    alignas(CACHE_LINE_SIZE) _Atomic size_t write_idx;
    size_t cached_read_idx;
    uint8_t pad1[CACHE_LINE_SIZE - sizeof(_Atomic size_t) - sizeof(size_t)];

    /* Consumer cache line (64 bytes) */
    alignas(CACHE_LINE_SIZE) _Atomic size_t read_idx;
    size_t cached_write_idx;
    uint8_t pad2[CACHE_LINE_SIZE - sizeof(_Atomic size_t) - sizeof(size_t)];

    /* Shared buffer geometry (64 bytes) */
    alignas(CACHE_LINE_SIZE) uint8_t *buffer;
    size_t elem_size;
    size_t capacity;
    size_t mask;
    uint8_t pad3[CACHE_LINE_SIZE - (sizeof(uint8_t *) + 3 * sizeof(size_t))];
} RingBuffer;

/**
 * @brief Initialize lock-free SPSC ring buffer.
 *
 * @param rb Pointer to RingBuffer struct.
 * @param storage Pre-allocated backing buffer of size (elem_size * capacity).
 * @param elem_size Byte size of each individual element.
 * @param capacity Number of elements (MUST be a non-zero power of two: 2^n).
 * @return true on success, false if parameters invalid or capacity not power of 2.
 */
bool ring_buffer_init(RingBuffer *rb, void *storage, size_t elem_size, size_t capacity);

/**
 * @brief Push single element into ring buffer (Producer thread only).
 *
 * @param rb Pointer to RingBuffer.
 * @param elem Pointer to element data to copy in.
 * @return true if pushed successfully, false if buffer full.
 */
bool ring_buffer_push(RingBuffer *rb, const void *elem);

/**
 * @brief Pop single element from ring buffer (Consumer thread only).
 *
 * @param rb Pointer to RingBuffer.
 * @param out_elem Destination pointer to copy element out to (may be NULL to discard).
 * @return true if popped successfully, false if buffer empty.
 */
bool ring_buffer_pop(RingBuffer *rb, void *out_elem);

/**
 * @brief Peek at head element without advancing read pointer (Consumer thread only).
 */
bool ring_buffer_peek(const RingBuffer *rb, void *out_elem);

/**
 * @brief Reserve write slot for zero-copy enqueue (Producer thread only).
 *
 * Call ring_buffer_commit_write() after writing payload.
 */
bool ring_buffer_reserve_write(RingBuffer *rb, void **out_slot);

/**
 * @brief Commit reserved write slot (Producer thread only).
 */
void ring_buffer_commit_write(RingBuffer *rb);

/**
 * @brief Peek read slot for zero-copy dequeue (Consumer thread only).
 *
 * Call ring_buffer_commit_read() after reading payload.
 */
bool ring_buffer_peek_read(RingBuffer *rb, const void **out_slot);

/**
 * @brief Commit read slot (Consumer thread only).
 */
void ring_buffer_commit_read(RingBuffer *rb);

/**
 * @brief Return count of occupied elements in the ring buffer.
 */
size_t ring_buffer_count(const RingBuffer *rb);

/**
 * @brief Return count of remaining free slots in the ring buffer.
 */
size_t ring_buffer_available(const RingBuffer *rb);

/**
 * @brief Query if buffer is empty.
 */
bool ring_buffer_is_empty(const RingBuffer *rb);

/**
 * @brief Query if buffer is full.
 */
bool ring_buffer_is_full(const RingBuffer *rb);


/* ========================================================================= */
/* 4. Power-Safe Crash-Resilient Persistence                                 */
/* ========================================================================= */

/**
 * @brief Power-safe atomic file write-and-rename with directory fsync.
 *
 * Designed for 24/7 battery-less host operation. Prevents 0-byte file truncation
 * and filesystem inode corruption during sudden AC power cut.
 *
 * Protocol: Sibling temp file -> write loop -> fsync(fd) -> close(fd) ->
 *           atomic rename -> open(dir) -> fsync(dir_fd) -> close(dir_fd).
 *
 * @param target_path Destination file path.
 * @param data Memory buffer to persist.
 * @param len Number of bytes to persist.
 * @return 0 (SYS_OK) on success, or -1 on failure with errno set.
 */
int atomic_write_rename(const char *target_path, const void *data, size_t len);

/**
 * @brief Power-safe atomic file write-and-rename with explicit file mode.
 *
 * @param target_path Destination file path.
 * @param data Memory buffer to persist.
 * @param len Number of bytes to persist.
 * @param mode File permissions mode (e.g., 0644).
 * @return 0 on success, or -1 on failure with errno set.
 */
int power_safe_atomic_write_mode(const char *target_path, const void *data, size_t len, mode_t mode);

#ifdef __cplusplus
}
#endif

#endif /* SYS_CORE_H */
