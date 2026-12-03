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

#include <array>
#include <cassert>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <exception>
#include <fstream>
#include <iostream>
#include <mutex>
#include <pthread_np.h>
#include <string>
#include <string_view>

#include "debug.hh"

/********************************************************************
 *
 *
 * Logging
 *
 *
 ********************************************************************/

static constexpr std::array<std::string_view, LEVEL_MAX> logLevelToPrefix {
    "ERROR", "WARNING", "INFO", "DEBUG"
};

static LOG_LEVEL logLevel = LEVEL_INFO;
static bool detached = false;
static std::fstream logStream;
static std::mutex logLock;
static constexpr size_t MAX_LOG = 256;

/*
 * Advance a buffer offset by the length snprintf()/vsnprintf() reported,
 * clamping to the bytes actually written when the output was truncated.
 */
static inline size_t
Debug_Advance(size_t off, int n)
{
    const size_t avail = MAX_LOG - off - 1;

    if (n <= 0)
        return off;
    return off +
        (static_cast<size_t>(n) < avail ? static_cast<size_t>(n) : avail);
}

bool
Debug_SetLevel(LOG_LEVEL level)
{
    if (level >= LEVEL_MAX || level < LEVEL_ERROR) {
        return false;
    }
    logLevel = level;
    return true;
}

/*
 * Formats the log entries and append them to the log.  Messages are written to
 * stderr if they are urgent enough (depending on build).  This function must
 * not log, throw exceptions, or use our ASSERT, PANIC, NOT_IMPLEMENTED macros.
 */
void
Debug_Log(LOG_LEVEL level, const char *fmt, ...)
{
    if (level > logLevel || level >= LEVEL_MAX || level < LEVEL_ERROR) {
        // reject messages more verbose than the configured level
        return;
    }

    va_list ap;
    char buf[MAX_LOG];
    size_t off;
    int n;

    time_t curTime;
    struct tm tmBuf;
    time(&curTime);
    off = strftime(buf, MAX_LOG, "[%Y-%m-%d %H:%M:%S @ thread ",
        localtime_r(&curTime, &tmBuf));

    n = snprintf(buf + off, MAX_LOG - off, "%d]", pthread_getthreadid_np());
    off = Debug_Advance(off, n);

    const std::string_view prefix = logLevelToPrefix[level];
    n = snprintf(buf + off, MAX_LOG - off, "[%.*s] - ",
        static_cast<int>(prefix.size()), prefix.data());
    off = Debug_Advance(off, n);

    va_start(ap, fmt);
    n = vsnprintf(buf + off, MAX_LOG - off, fmt, ap);
    va_end(ap);
    size_t len = Debug_Advance(off, n);

    if (!detached) {
        std::cerr.write(buf, len);
    }

    std::lock_guard<std::mutex> lg(logLock);

    if (logStream.is_open()) {
        logStream.write(buf, len);
    }
}

void
Debug_Perror(const char *file, int line, const char *func, const char *fmt, ...)
{
    char msg[MAX_LOG];
    char errbuf[MAX_LOG];
    const int err = errno;

    if (strerror_r(err, errbuf, sizeof(errbuf)) != 0) {
        std::strncpy(errbuf, "unknown error", sizeof(errbuf));
    }

    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    Debug_Log(LEVEL_ERROR, "[%s:%d %s] %s: %s\n", file, line, func, msg,
        errbuf);
}

static void
Debug_Terminate()
{
    if (logStream.is_open()) {
        logStream.flush();
    }
    std::abort();
}

int
Debug_OpenLog(const std::string &logPath)
{
    if (logPath == "") {
        errno = EINVAL;
        return -1;
    }

    std::set_terminate(Debug_Terminate);

    std::lock_guard<std::mutex> lg(logLock);
    if (logStream.is_open()) {
        logStream.close();
    }

    logStream.open(logPath.c_str(), std::fstream::out | std::fstream::app);
    if (!logStream.is_open()) {
        return -1;
    }

    return 0;
}

void
Debug_Detach()
{
    detached = true;
}
