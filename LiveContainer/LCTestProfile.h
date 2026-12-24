// Policy and version parsing shared by the test-profile runtime and C tests.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

typedef struct {
    int major;
    int minor;
    int patch;
} LCTestVersion;

// Accept 15.0 or 15.0.1, not arbitrary strings or partial conversions.
static inline bool LCParseTestVersion(const char *text, LCTestVersion *result) {
    if (!text || !result) return false;
    int parts[3] = {0, 0, 0};
    int count = 0;
    const unsigned char *p = (const unsigned char *)text;
    while (*p && count < 3) {
        int value = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            if (++digits > 2) return false;
            value = value * 10 + (*p++ - '0');
        }
        if (!digits) return false;
        parts[count++] = value;
        if (!*p) break;
        if (*p++ != '.' || !*p) return false;
    }
    if (*p || count < 2 || parts[0] < 10) return false;
    *result = (LCTestVersion){parts[0], parts[1], parts[2]};
    return true;
}

static inline bool LCTestVersionAtLeast(LCTestVersion value, LCTestVersion requested) {
    if (value.major != requested.major) return value.major > requested.major;
    if (value.minor != requested.minor) return value.minor > requested.minor;
    return value.patch >= requested.patch;
}

// This represents the local operator workflow, not a security boundary.
static inline bool LCTestProfileApproved(bool testApp, const char *requestID,
                                         const char *approvedID,
                                         const char *email, const char *reason,
                                         const char *boundBundle, const char *actualBundle) {
    return testApp && requestID && *requestID && approvedID &&
        strcmp(requestID, approvedID) == 0 && email && *email && reason && *reason &&
        boundBundle && *boundBundle && actualBundle && strcmp(boundBundle, actualBundle) == 0;
}
