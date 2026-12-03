/*
 * Copyright (c) 2012-2018 Ali Mashtizadeh
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR(S) DISCLAIM ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL AUTHORS BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#pragma once
#include <cerrno>
#include <cstring>
#include <string>

enum LOG_LEVEL {
    LEVEL_ERROR = 0,
    LEVEL_WARN,
    LEVEL_INFO,
    LEVEL_DEBUG,
    LEVEL_MAX
};

#define ERROR(fmt, ...)                                                \
    Debug_Log(LEVEL_ERROR, "[%s:%d %s] " fmt "\n", __FILE__, __LINE__, \
        __func__, ##__VA_ARGS__)
#define WARNING(fmt, ...)                                             \
    Debug_Log(LEVEL_WARN, "[%s:%d %s] " fmt "\n", __FILE__, __LINE__, \
        __func__, ##__VA_ARGS__)
#define INFO(fmt, ...)                                                \
    Debug_Log(LEVEL_INFO, "[%s:%d %s] " fmt "\n", __FILE__, __LINE__, \
        __func__, ##__VA_ARGS__)
#define DEBUG(fmt, ...)                                                \
    Debug_Log(LEVEL_DEBUG, "[%s:%d %s] " fmt "\n", __FILE__, __LINE__, \
        __func__, ##__VA_ARGS__)
#define PERROR(fmt, ...) \
    Debug_Perror(__FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)

void Debug_Detach();
int Debug_OpenLog(const std::string &logPath);
void Debug_Log(LOG_LEVEL level, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
void Debug_Perror(const char *file, int line, const char *func, const char *fmt,
    ...) __attribute__((format(printf, 4, 5)));
bool Debug_SetLevel(LOG_LEVEL level);
