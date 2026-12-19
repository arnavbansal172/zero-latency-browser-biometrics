/**
 * @file sys_core.c
 * @brief Hardened Systems C Core Implementation: Arena Allocator, Bounded Slices,
 *        SPSC Ring Buffer, and Power-Safe Persistence.
 * @version 1.0.0
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "sys_core.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <limits.h>
#include <errno.h>

/* ========================================================================= */
/* Helper Functions                                                          */
/* ========================================================================= */

static inline bool is_power_of_two(size_t x) {
    return (x != 0) && ((x & (x - 1)) == 0);
}

static int resolve_parent_dir(const char *path, char *dir_buf, size_t dir_buf_size) {
    if (!path || !dir_buf || dir_buf_size == 0) {
        errno = EINVAL;
        return -1;
    }
    const char *last_slash = strrchr(path, '/');
    if (!last_slash) {
        /* Relative path in current directory */
        if (dir_buf_size < 2) {
            errno = ENAMETOOLONG;
            return -1;
        }
        dir_buf[0] = '.';
        dir_buf[1] = '\0';
        return 0;
    }
    if (last_slash == path) {
        /* Root directory "/" */
        if (dir_buf_size < 2) {
            errno = ENAMETOOLONG;
            return -1;
        }
        dir_buf[0] = '/';
        dir_buf[1] = '\0';
        return 0;
    }
    size_t dir_len = (size_t)(last_slash - path);
    if (dir_len >= dir_buf_size) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(dir_buf, path, dir_len);
    dir_buf[dir_len] = '\0';
    return 0;
}

/* ========================================================================= */
/* 1. Arena Memory Allocator                                                 */
/* ========================================================================= */

void arena_init(Arena *arena, uint8_t *buffer, size_t capacity) {
    if (!arena) return;
    arena->buffer = buffer;
    arena->capacity = capacity;
    arena->offset = 0;
}

void *arena_alloc(Arena *arena, size_t size, size_t alignment) {
    if (!arena || !arena->buffer || size == 0) {
        return NULL;
    }
    if (alignment == 0) {
        alignment = ARENA_DEFAULT_ALIGNMENT;
    }
    if (!is_power_of_two(alignment)) {
        return NULL;
    }

    /* Compute physical alignment on current target address */
    uintptr_t current_addr = (uintptr_t)(arena->buffer + arena->offset);
    size_t modulo = (size_t)(current_addr & (alignment - 1));
    size_t padding = (modulo == 0) ? 0 : (alignment - modulo);

    /* Safe overflow checking (CERT C INT30-C, MEM35-C) */
    if (arena->offset > arena->capacity) {
        return NULL;
    }
    size_t remaining = arena->capacity - arena->offset;
    if (padding > remaining) {
        return NULL;
    }
    if (size > (remaining - padding)) {
        return NULL;
    }

    size_t new_offset = arena->offset + padding + size;
    void *ptr = (void *)(arena->buffer + arena->offset + padding);
    arena->offset = new_offset;
    return ptr;
}

void *arena_alloc_zero(Arena *arena, size_t size, size_t alignment) {
    void *ptr = arena_alloc(arena, size, alignment);
    if (ptr) {
        memset(ptr, 0, size);
    }
    return ptr;
}

ArenaTemp arena_temp_begin(Arena *arena) {
    ArenaTemp temp;
    temp.arena = arena;
    temp.previous_offset = arena ? arena->offset : 0;
    return temp;
}

void arena_temp_end(ArenaTemp temp) {
    if (temp.arena && temp.previous_offset <= temp.arena->offset) {
        temp.arena->offset = temp.previous_offset;
    }
}

void arena_reset(Arena *arena) {
    if (arena) {
        arena->offset = 0;
    }
}

size_t arena_available(const Arena *arena) {
    if (!arena || arena->offset >= arena->capacity) {
        return 0;
    }
    return arena->capacity - arena->offset;
}

size_t arena_used(const Arena *arena) {
    return arena ? arena->offset : 0;
}

/* ========================================================================= */
/* 2. Bounded ByteSlice Primitives                                           */
/* ========================================================================= */

ByteSlice byte_slice_from_raw(const void *data, size_t length) {
    if (!data && length > 0) {
        return BYTE_SLICE_EMPTY;
    }
    return (ByteSlice){ .data = (const uint8_t *)data, .length = length };
}

ByteSlice byte_slice_from_cstr(const char *str) {
    if (!str) {
        return BYTE_SLICE_EMPTY;
    }
    return (ByteSlice){ .data = (const uint8_t *)str, .length = strlen(str) };
}

bool byte_slice_is_empty(ByteSlice slice) {
    return slice.length == 0 || slice.data == NULL;
}

int byte_slice_sub(ByteSlice src, size_t offset, size_t len, ByteSlice *out) {
    if (!out) {
        return SYS_ERR_INVALID_ARGUMENT;
    }
    /* Safe unsigned overflow detection (CERT C ARR30-C, INT30-C) */
    if (offset > src.length) {
        *out = BYTE_SLICE_EMPTY;
        return SYS_ERR_OUT_OF_BOUNDS;
    }
    if (len > (src.length - offset)) {
        *out = BYTE_SLICE_EMPTY;
        return SYS_ERR_OUT_OF_BOUNDS;
    }
    out->data = src.data + offset;
    out->length = len;
    return SYS_OK;
}

int byte_slice_compare(ByteSlice a, ByteSlice b) {
    size_t min_len = (a.length < b.length) ? a.length : b.length;
    if (min_len > 0 && a.data && b.data) {
        int cmp = memcmp(a.data, b.data, min_len);
        if (cmp != 0) {
            return cmp;
        }
    }
    if (a.length < b.length) return -1;
    if (a.length > b.length) return 1;
    return 0;
}

bool byte_slice_equals(ByteSlice a, ByteSlice b) {
    if (a.length != b.length) {
        return false;
    }
    if (a.length == 0) {
        return true;
    }
    if (!a.data || !b.data) {
        return false;
    }
    return memcmp(a.data, b.data, a.length) == 0;
}

bool byte_slice_equals_constant_time(ByteSlice a, ByteSlice b) {
    if (a.length != b.length) {
        return false;
    }
    if (a.length == 0) {
        return true;
    }
    if (!a.data || !b.data) {
        return false;
    }
    uint8_t diff = 0;
    for (size_t i = 0; i < a.length; ++i) {
        diff = (uint8_t)(diff | (uint8_t)(a.data[i] ^ b.data[i]));
    }
    return diff == 0;
}

bool byte_slice_starts_with(ByteSlice src, ByteSlice prefix) {
    if (src.length < prefix.length) {
        return false;
    }
    if (prefix.length == 0) {
        return true;
    }
    if (!src.data || !prefix.data) {
        return false;
    }
    return memcmp(src.data, prefix.data, prefix.length) == 0;
}

bool byte_slice_ends_with(ByteSlice src, ByteSlice suffix) {
    if (src.length < suffix.length) {
        return false;
    }
    if (suffix.length == 0) {
        return true;
    }
    if (!src.data || !suffix.data) {
        return false;
    }
    return memcmp(src.data + (src.length - suffix.length), suffix.data, suffix.length) == 0;
}

ssize_t byte_slice_find_byte(ByteSlice src, uint8_t target) {
    if (src.length == 0 || !src.data) {
        return -1;
    }
    const void *found = memchr(src.data, (int)target, src.length);
    if (!found) {
        return -1;
    }
    return (ssize_t)((const uint8_t *)found - src.data);
}

ssize_t byte_slice_find_slice(ByteSlice haystack, ByteSlice needle) {
    if (needle.length == 0) {
        return 0;
    }
    if (haystack.length < needle.length || !haystack.data || !needle.data) {
        return -1;
    }
    size_t max_scan = haystack.length - needle.length;
    for (size_t i = 0; i <= max_scan; ++i) {
        if (haystack.data[i] == needle.data[0]) {
            if (memcmp(&haystack.data[i], needle.data, needle.length) == 0) {
                return (ssize_t)i;
            }
        }
    }
    return -1;
}

ssize_t byte_slice_find_last_byte(ByteSlice src, uint8_t target) {
    if (src.length == 0 || !src.data) {
        return -1;
    }
    for (size_t i = src.length; i > 0; --i) {
        if (src.data[i - 1] == target) {
            return (ssize_t)(i - 1);
        }
    }
    return -1;
}

int byte_slice_copy(ByteSlice src, uint8_t *dest, size_t dest_cap) {
    if (!dest) {
        return SYS_ERR_INVALID_ARGUMENT;
    }
    if (dest_cap < src.length) {
        return SYS_ERR_BUFFER_TOO_SMALL;
    }
    if (src.length > 0 && src.data) {
        memcpy(dest, src.data, src.length);
    }
    return SYS_OK;
}

int byte_slice_to_cstr(ByteSlice src, char *dest, size_t dest_cap) {
    if (!dest || dest_cap == 0) {
        return SYS_ERR_INVALID_ARGUMENT;
    }
    /* CERT C STR31-C: Guarantee storage for string null-terminator */
    if (src.length >= dest_cap) {
        return SYS_ERR_BUFFER_TOO_SMALL;
    }
    if (src.length > 0 && src.data) {
        memcpy(dest, src.data, src.length);
    }
    dest[src.length] = '\0';
    return SYS_OK;
}

char *byte_slice_dup_cstr(Arena *arena, ByteSlice src) {
    if (!arena) {
        return NULL;
    }
    /* Allocate length + 1 byte for null terminator */
    char *str = (char *)arena_alloc(arena, src.length + 1, sizeof(char));
    if (!str) {
        return NULL;
    }
    if (src.length > 0 && src.data) {
        memcpy(str, src.data, src.length);
    }
    str[src.length] = '\0';
    return str;
}

ByteSlice byte_slice_trim_whitespace(ByteSlice src) {
    if (src.length == 0 || !src.data) {
        return BYTE_SLICE_EMPTY;
    }
    size_t start = 0;
    while (start < src.length) {
        uint8_t c = src.data[start];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f') {
            start++;
        } else {
            break;
        }
    }
    size_t end = src.length;
    while (end > start) {
        uint8_t c = src.data[end - 1];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f') {
            end--;
        } else {
            break;
        }
    }
    return (ByteSlice){ .data = src.data + start, .length = end - start };
}

bool byte_slice_split_once(ByteSlice src, uint8_t delimiter, ByteSlice *out_first, ByteSlice *out_second) {
    if (!out_first || !out_second) {
        return false;
    }
    ssize_t idx = byte_slice_find_byte(src, delimiter);
    if (idx < 0) {
        *out_first = src;
        *out_second = BYTE_SLICE_EMPTY;
        return false;
    }
    out_first->data = src.data;
    out_first->length = (size_t)idx;
    out_second->data = src.data + (size_t)idx + 1;
    out_second->length = src.length - (size_t)idx - 1;
    return true;
}

/* ========================================================================= */
/* 3. Lock-Free SPSC Ring Buffer                                             */
/* ========================================================================= */

bool ring_buffer_init(RingBuffer *rb, void *storage, size_t elem_size, size_t capacity) {
    if (!rb || !storage || elem_size == 0 || !is_power_of_two(capacity)) {
        return false;
    }
    atomic_init(&rb->write_idx, 0);
    rb->cached_read_idx = 0;
    memset(rb->pad1, 0, sizeof(rb->pad1));

    atomic_init(&rb->read_idx, 0);
    rb->cached_write_idx = 0;
    memset(rb->pad2, 0, sizeof(rb->pad2));

    rb->buffer = (uint8_t *)storage;
    rb->elem_size = elem_size;
    rb->capacity = capacity;
    rb->mask = capacity - 1;
    memset(rb->pad3, 0, sizeof(rb->pad3));
    return true;
}

bool ring_buffer_push(RingBuffer *rb, const void *elem) {
    if (!rb || !elem) {
        return false;
    }
    size_t write_idx = atomic_load_explicit(&rb->write_idx, memory_order_relaxed);
    if (write_idx - rb->cached_read_idx >= rb->capacity) {
        rb->cached_read_idx = atomic_load_explicit(&rb->read_idx, memory_order_acquire);
        if (write_idx - rb->cached_read_idx >= rb->capacity) {
            return false; /* Buffer full */
        }
    }

    uint8_t *slot = rb->buffer + ((write_idx & rb->mask) * rb->elem_size);
    memcpy(slot, elem, rb->elem_size);

    atomic_store_explicit(&rb->write_idx, write_idx + 1, memory_order_release);
    return true;
}

bool ring_buffer_pop(RingBuffer *rb, void *out_elem) {
    if (!rb) {
        return false;
    }
    size_t read_idx = atomic_load_explicit(&rb->read_idx, memory_order_relaxed);
    if (read_idx == rb->cached_write_idx) {
        rb->cached_write_idx = atomic_load_explicit(&rb->write_idx, memory_order_acquire);
        if (read_idx == rb->cached_write_idx) {
            return false; /* Buffer empty */
        }
    }

    const uint8_t *slot = rb->buffer + ((read_idx & rb->mask) * rb->elem_size);
    if (out_elem) {
        memcpy(out_elem, slot, rb->elem_size);
    }

    atomic_store_explicit(&rb->read_idx, read_idx + 1, memory_order_release);
    return true;
}

bool ring_buffer_peek(const RingBuffer *rb, void *out_elem) {
    if (!rb || !out_elem) {
        return false;
    }
    size_t read_idx = atomic_load_explicit(&rb->read_idx, memory_order_relaxed);
    size_t write_idx = atomic_load_explicit(&rb->write_idx, memory_order_acquire);
    if (read_idx == write_idx) {
        return false;
    }
    const uint8_t *slot = rb->buffer + ((read_idx & rb->mask) * rb->elem_size);
    memcpy(out_elem, slot, rb->elem_size);
    return true;
}

bool ring_buffer_reserve_write(RingBuffer *rb, void **out_slot) {
    if (!rb || !out_slot) {
        return false;
    }
    size_t write_idx = atomic_load_explicit(&rb->write_idx, memory_order_relaxed);
    if (write_idx - rb->cached_read_idx >= rb->capacity) {
        rb->cached_read_idx = atomic_load_explicit(&rb->read_idx, memory_order_acquire);
        if (write_idx - rb->cached_read_idx >= rb->capacity) {
            return false;
        }
    }
    *out_slot = rb->buffer + ((write_idx & rb->mask) * rb->elem_size);
    return true;
}

void ring_buffer_commit_write(RingBuffer *rb) {
    if (!rb) return;
    size_t write_idx = atomic_load_explicit(&rb->write_idx, memory_order_relaxed);
    atomic_store_explicit(&rb->write_idx, write_idx + 1, memory_order_release);
}

bool ring_buffer_peek_read(RingBuffer *rb, const void **out_slot) {
    if (!rb || !out_slot) {
        return false;
    }
    size_t read_idx = atomic_load_explicit(&rb->read_idx, memory_order_relaxed);
    if (read_idx == rb->cached_write_idx) {
        rb->cached_write_idx = atomic_load_explicit(&rb->write_idx, memory_order_acquire);
        if (read_idx == rb->cached_write_idx) {
            return false;
        }
    }
    *out_slot = rb->buffer + ((read_idx & rb->mask) * rb->elem_size);
    return true;
}

void ring_buffer_commit_read(RingBuffer *rb) {
    if (!rb) return;
    size_t read_idx = atomic_load_explicit(&rb->read_idx, memory_order_relaxed);
    atomic_store_explicit(&rb->read_idx, read_idx + 1, memory_order_release);
}

size_t ring_buffer_count(const RingBuffer *rb) {
    if (!rb) return 0;
    size_t write_idx = atomic_load_explicit(&rb->write_idx, memory_order_acquire);
    size_t read_idx = atomic_load_explicit(&rb->read_idx, memory_order_acquire);
    size_t count = (size_t)(write_idx - read_idx);
    return (count <= rb->capacity) ? count : 0;
}

size_t ring_buffer_available(const RingBuffer *rb) {
    if (!rb) return 0;
    size_t count = ring_buffer_count(rb);
    return (count < rb->capacity) ? (rb->capacity - count) : 0;
}

bool ring_buffer_is_empty(const RingBuffer *rb) {
    if (!rb) return true;
    return ring_buffer_count(rb) == 0;
}

bool ring_buffer_is_full(const RingBuffer *rb) {
    if (!rb) return false;
    return ring_buffer_count(rb) >= rb->capacity;
}

/* ========================================================================= */
/* 4. Power-Safe Persistence                                                 */
/* ========================================================================= */

int power_safe_atomic_write_mode(const char *target_path, const void *data, size_t len, mode_t mode) {
    if (!target_path || (!data && len > 0)) {
        errno = EINVAL;
        return -1;
    }

    char parent_dir[PATH_MAX];
    if (resolve_parent_dir(target_path, parent_dir, sizeof(parent_dir)) < 0) {
        return -1;
    }

    /* Create sibling temporary file in the exact same directory */
    char tmp_path[PATH_MAX];
    int written = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.XXXXXX", target_path);
    if (written < 0 || (size_t)written >= sizeof(tmp_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }

    int fd = mkstemp(tmp_path);
    if (fd < 0) {
        return -1;
    }

    /* Apply explicit permissions */
    if (fchmod(fd, mode) < 0) {
        int err = errno;
        close(fd);
        unlink(tmp_path);
        errno = err;
        return -1;
    }

    /* Write loop handling partial writes and EINTR interrupts */
    size_t total_written = 0;
    const uint8_t *ptr = (const uint8_t *)data;
    while (total_written < len) {
        ssize_t n = write(fd, ptr + total_written, len - total_written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(fd);
            unlink(tmp_path);
            errno = err;
            return -1;
        }
        total_written += (size_t)n;
    }

    /* Flush payload and inode metadata to physical NVMe storage */
    if (fsync(fd) < 0) {
        int err = errno;
        close(fd);
        unlink(tmp_path);
        errno = err;
        return -1;
    }

    if (close(fd) < 0) {
        int err = errno;
        unlink(tmp_path);
        errno = err;
        return -1;
    }

    /* Atomic POSIX rename replacing destination inode */
    if (rename(tmp_path, target_path) < 0) {
        int err = errno;
        unlink(tmp_path);
        errno = err;
        return -1;
    }

    /* Flush parent directory metadata to commit the directory entry */
    int dir_fd = open(parent_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd >= 0) {
        (void)fsync(dir_fd);
        close(dir_fd);
    }

    return 0;
}

int atomic_write_rename(const char *target_path, const void *data, size_t len) {
    return power_safe_atomic_write_mode(target_path, data, len, 0644);
}
