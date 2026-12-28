#ifndef WDB_TERMINUS_H
#define WDB_TERMINUS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Overwrite `targetPath` in the in-memory file cache with `dataSize` bytes
// from `data`, zero-filling the rest of the file.  The Terminus kernel
// read/write session is opened and closed inside this call.
int wdb_terminus_overwrite_font(const char *targetPath,
                                const void *data,
                                size_t dataSize);

const char *wdb_terminus_last_error(void);

#ifdef __cplusplus
}
#endif

#endif
