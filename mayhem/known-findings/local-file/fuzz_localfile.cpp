// local-file: CascOpenLocalFile on a standalone BLTE-encoded file (the format of a file inside a data archive),
// then the same size / file-info / read calls an application makes. Covers the BLTE frame parser, the
// decompressors (zlib, LZ4-less 'N'/'Z' frames) and the Salsa20/ARC4 block decryptor.
#include <string>

#include <fuzzer/FuzzedDataProvider.h>

#include "harness_util.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return -1;

    FuzzedDataProvider fdp(data, size);
    // The open flags are part of the public API; the fuzzer picks the combination.
    DWORD flags = 0;
    uint8_t sel = fdp.ConsumeIntegral<uint8_t>();
    if (sel & 1)
        flags |= CASC_STRICT_DATA_CHECK;
    if (sel & 2)
        flags |= CASC_OVERCOME_ENCRYPTED;

    ScratchDir dir;
    if (!dir.ok())
        return -1;
    dir.write("input.blte", fdp.ConsumeRemainingBytesAsString());

    HANDLE hFile = nullptr;
    std::string path = dir.path + "/input.blte";
    if (!CascOpenLocalFile(path.c_str(), flags, &hFile))
        return 0;

    exercise_file(hFile);
    CascCloseFile(hFile);
    return 0;
}
