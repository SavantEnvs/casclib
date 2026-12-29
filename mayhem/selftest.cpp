// Known-answer checks of CascLib's public behavior, run by mayhem/test.sh. Upstream's own test program
// (test/CascTest.cpp) needs real Blizzard game installs, so these build their inputs in memory/on disk:
// the CSV parser, BLTE decoding through CascOpenLocalFile, and the build-file validation of CascOpenStorage.
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <unistd.h>

#include "CascLib.h"
#include "CascCommon.h"

static int g_pass = 0, g_fail = 0;

static void check(const char *name, bool ok) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    ok ? g_pass++ : g_fail++;
}

static bool write_file(const std::string &path, const std::vector<unsigned char> &bytes) {
    FILE *f = fopen(path.c_str(), "wb");
    if (!f)
        return false;
    bool ok = fwrite(bytes.data(), 1, bytes.size(), f) == bytes.size();
    return fclose(f) == 0 && ok;
}

static std::string read_blte(const std::string &path, ULONGLONG *size_out, bool *opened) {
    HANDLE h = nullptr;
    std::string out;
    *opened = CascOpenLocalFile(path.c_str(), 0, &h);
    if (!*opened)
        return out;
    CascGetFileSize64(h, size_out);
    char buf[256];
    DWORD got = 0;
    while (CascReadFile(h, buf, sizeof(buf), &got) && got != 0)
        out.append(buf, got);
    CascCloseFile(h);
    return out;
}

int main() {
    // 1. CSV: header, two rows, column lookup by name and by index.
    {
        std::string text = "Region!STRING:0|Name!STRING:0|Active!DEC:1\nus|alpha|1\neu|beta|0\n";
        std::vector<unsigned char> buf(text.begin(), text.end());
        CASC_CSV csv(0x40, true);
        bool loaded = csv.Load(buf.data(), buf.size()) == ERROR_SUCCESS;
        check("csv-loads", loaded);
        check("csv-line-count", loaded && csv.GetLineCount() == 2);
        check("csv-by-name", loaded && csv.GetLineCount() == 2 && !strcmp(csv[1]["Name!STRING:0"].szValue, "beta"));
        check("csv-by-index", loaded && csv.GetLineCount() == 2 && csv[(size_t)0].GetColumnCount() == 3 &&
                                  !strcmp(csv[(size_t)0][CSV_ZERO].szValue, "us"));
        check("csv-column-index", loaded && csv.GetColumnIndex("Active!DEC:1") == 2);
    }

    // 2. BLTE: a single stored ('N') frame decodes to its payload.
    {
        std::string payload = "hello casc";
        // "BLTE", header size 0x24 (BE), 0x0F, one frame (24-bit BE); the frame is
        // EncodedSize (BE) = 1 + payload, ContentSize (BE) = payload, 16-byte hash (not checked here).
        unsigned char n = (unsigned char)payload.size();
        std::vector<unsigned char> blte = {'B', 'L', 'T', 'E', 0, 0, 0, 0x24, 0x0F, 0, 0, 1,
                                           0, 0, 0, (unsigned char)(n + 1), 0, 0, 0, n};
        blte.insert(blte.end(), 16, 0);
        blte.push_back('N');
        blte.insert(blte.end(), payload.begin(), payload.end());
        std::string path = "selftest-stored.blte";
        write_file(path, blte);
        ULONGLONG size = 0;
        bool opened = false;
        std::string got = read_blte(path, &size, &opened);
        check("blte-open", opened);
        check("blte-content", got == payload);
        check("blte-size", size == payload.size());
        unlink(path.c_str());
    }

    // 3. BLTE with a bad signature must be rejected rather than returned as data.
    {
        std::vector<unsigned char> junk = {'X', 'L', 'T', 'E', 0, 0, 0, 0, 'N', 'a', 'b'};
        std::string path = "selftest-bad.blte";
        write_file(path, junk);
        ULONGLONG size = 0;
        bool opened = false;
        std::string got = read_blte(path, &size, &opened);
        check("blte-bad-signature-rejected", got.empty());
        unlink(path.c_str());
    }

    // 4. CascOpenStorage on a directory without any build file fails, and the error is reported.
    {
        HANDLE h = nullptr;
        bool opened = CascOpenStorage("/nonexistent-casc-dir", 0, &h);
        check("storage-missing-dir-rejected", !opened && h == nullptr);
    }

    printf("selftest: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
