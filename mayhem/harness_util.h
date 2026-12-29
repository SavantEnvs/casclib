// Shared helpers for the CascLib harnesses: a per-input scratch storage directory under $TMPDIR
// and a walk over an opened storage that exercises the file APIs.
#ifndef MAYHEM_HARNESS_UTIL_H
#define MAYHEM_HARNESS_UTIL_H

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include <ftw.h>
#include <sys/stat.h>
#include <unistd.h>

#include "CascLib.h"

// A fresh directory per input, removed on destruction, so each input's result depends only on that input.
struct ScratchDir {
    std::string path;

    ScratchDir() {
        const char *base = getenv("TMPDIR");
        std::string tmpl = std::string(base && *base ? base : "/tmp") + "/casc-fuzz-XXXXXX";
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        if (mkdtemp(buf.data()) != nullptr)
            path = buf.data();
    }

    ~ScratchDir() {
        if (!path.empty())
            nftw(path.c_str(), [](const char *p, const struct stat *, int, struct FTW *) { return remove(p); },
                 16, FTW_DEPTH | FTW_PHYS);
    }

    bool ok() const { return !path.empty(); }

    bool mkdirs(const std::string &rel) const {
        std::string cur = path;
        size_t pos = 0;
        while (pos <= rel.size()) {
            size_t next = rel.find('/', pos);
            if (next == std::string::npos)
                next = rel.size();
            cur += "/" + rel.substr(pos, next - pos);
            if (mkdir(cur.c_str(), 0700) != 0 && access(cur.c_str(), F_OK) != 0)
                return false;
            pos = next + 1;
        }
        return true;
    }

    // Writes `rel` (relative to the scratch dir, parent directories created) with the given bytes.
    bool write(const std::string &rel, const void *data, size_t size) const {
        size_t slash = rel.rfind('/');
        if (slash != std::string::npos && !mkdirs(rel.substr(0, slash)))
            return false;
        FILE *f = fopen((path + "/" + rel).c_str(), "wb");
        if (!f)
            return false;
        bool good = size == 0 || fwrite(data, 1, size, f) == size;
        return fclose(f) == 0 && good;
    }

    bool write(const std::string &rel, const std::string &data) const { return write(rel, data.data(), data.size()); }
};

// Reads an opened file the way a real caller does: size, every info class, then the whole content.
static inline void exercise_file(HANDLE hFile) {
    ULONGLONG size = 0;
    CascGetFileSize64(hFile, &size);

    CASC_FILE_INFO_CLASS classes[] = {CascFileContentKey, CascFileEncodedKey, CascFileFullInfo, CascFileSpanInfo};
    for (CASC_FILE_INFO_CLASS cls : classes) {
        size_t needed = 0;
        CascGetFileInfo(hFile, cls, nullptr, 0, &needed);
        if (needed != 0) {
            std::vector<uint8_t> info(needed);
            CascGetFileInfo(hFile, cls, info.data(), info.size(), &needed);
        }
    }

    uint8_t buf[4096];
    DWORD got = 0;
    while (CascReadFile(hFile, buf, sizeof(buf), &got) && got != 0) {
    }
}

// Enumerates every file of an opened storage and exercises each one.
static inline void walk_storage(HANDLE hStorage) {
    CASC_FIND_DATA fd;
    HANDLE hFind = CascFindFirstFile(hStorage, "*", &fd, nullptr);
    if (hFind == nullptr || hFind == INVALID_HANDLE_VALUE)
        return;
    do {
        HANDLE hFile = nullptr;
        if (CascOpenFile(hStorage, fd.szFileName, 0, 0, &hFile)) {
            exercise_file(hFile);
            CascCloseFile(hFile);
        }
    } while (CascFindNextFile(hFind, &fd));
    CascFindClose(hFind);
}

#endif
