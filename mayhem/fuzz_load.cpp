// parse-load: CascOpenStorage on a directory whose build-description file is the fuzz input.
//
// The legacy harness wrote the input to a random file name, which CascOpenStorage rejects before parsing
// anything (it needs a directory, or a file named .build.info/.build.db/versions). Here the first input byte
// picks which local build file (.build.info or .build.db) the rest of the input becomes, and CascOpenStorage
// is called on the directory like a real caller does.
//
// "versions"+"cdns" is not fuzzed: a storage with a "versions" file is always opened as ONLINE
// (src/CascOpenStorage.cpp:1187), so every missing config is downloaded over HTTP from the CDN hosts named in
// the input (FetchCascFile, src/CascFiles.cpp) — the result would depend on the network, and DNS lookups hang.
#include <string>

#include <fuzzer/FuzzedDataProvider.h>

#include "harness_util.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return -1;

    // The selector is data[0] explicitly: FuzzedDataProvider::ConsumeIntegral reads from the END of the buffer,
    // which would make the seeds' trailing newline pick the file type instead of their first byte.
    unsigned kind = data[0] % 2;
    FuzzedDataProvider fdp(data + 1, size - 1);

    ScratchDir dir;
    if (!dir.ok())
        return -1;

    dir.write(kind == 0 ? ".build.info" : ".build.db", fdp.ConsumeRemainingBytesAsString());

    HANDLE hStorage = nullptr;
    if (!CascOpenStorage(dir.path.c_str(), 0, &hStorage))
        return 0;

    walk_storage(hStorage);
    CascCloseStorage(hStorage);
    return 0;
}
