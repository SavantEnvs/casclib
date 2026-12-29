// csv: the CASC_CSV parser behind .build.info, .build.db, versions and cdns, in isolation. Parses the
// buffer with and without a header line, then reads every column the way the callers in CascFiles.cpp do.
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "CascLib.h"
#include "CascCommon.h"

static void read_all(CASC_CSV &csv) {
    size_t lines = csv.GetLineCount();
    for (size_t i = 0; i < lines; i++) {
        const CASC_CSV_LINE &line = csv[i];
        for (size_t c = 0; c < line.GetColumnCount(); c++) {
            const CASC_CSV_COLUMN &col = line[c];
            if (col.szValue != nullptr && col.nLength != 0)
                (void)col.szValue[col.nLength - 1];
        }
        (void)csv[i]["Active!DEC:1"];
        (void)csv[i]["Build Key!HEX:16"];
    }
    (void)csv.GetColumnIndex("Region!STRING:0");
    (void)csv.GetHeaderColumns();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return -1;

    FuzzedDataProvider fdp(data, size);
    bool has_header = fdp.ConsumeBool();
    std::string buf = fdp.ConsumeRemainingBytesAsString();  // data() is never null, as for a loaded file

    // Load() copies the buffer before parsing it.
    CASC_CSV csv(0x40, has_header);
    if (csv.Load((LPBYTE)buf.data(), buf.size()) == ERROR_SUCCESS)
        read_all(csv);
    return 0;
}
