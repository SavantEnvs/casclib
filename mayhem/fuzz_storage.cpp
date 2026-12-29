// storage: a whole synthetic local CASC storage whose ENCODING manifest, build config and CDN config are
// carved from the fuzz input.
//
// A real storage is a tree: .build.info names a build config and a CDN config by their MD5 (CascLib verifies
// each config file against it), the build config names the ENCODING manifest by content key and encoded key, an
// index file (.idx) maps that encoded key to a place in a data archive (data.000), and the archive holds the
// manifest as a BLTE file whose frames carry MD5s that CascLib checks. A raw byte string never gets past those
// checks, so this harness builds the consistent skeleton an installer would write (hashes, index, headers,
// frame table computed from the carved bytes) and leaves the *contents* to the fuzzer:
//   - extra lines of the build config, and the whole CDN config,
//   - the one BLTE frame: its type byte (stored/zlib/encrypted/...) and body; with a stored frame the body is
//     the ENCODING manifest, parsed by LoadEncodingManifest,
//   - the declared content size of the frame.
// Then CascOpenStorage runs on the directory and the harness walks whatever opened.
#include <string>

#include <fuzzer/FuzzedDataProvider.h>

#include "hashes/md5.h"
#include "harness_util.h"

#include "jenkins/lookup.h"

static std::string md5_raw(const std::string &s) {
    MD5_CTX ctx;
    unsigned char digest[16];
    MD5_Init(&ctx);
    MD5_Update(&ctx, s.data(), s.size());
    MD5_Final(digest, &ctx);
    return std::string((const char *)digest, 16);
}

static std::string hex(const std::string &raw) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (unsigned char b : raw) {
        out += digits[b >> 4];
        out += digits[b & 15];
    }
    return out;
}

static void put_be32(std::string &s, uint32_t v) {
    for (int shift = 24; shift >= 0; shift -= 8)
        s += (char)(v >> shift);
}

static void put_le32(std::string &s, uint32_t v) {
    for (int shift = 0; shift < 32; shift += 8)
        s += (char)(v >> shift);
}

static std::string config_path(const std::string &h) {
    return "Data/config/" + h.substr(0, 2) + "/" + h.substr(2, 2) + "/" + h;
}

// Index file, version 2, bucket 0, holding one EKey entry: ekey -> data.000 offset 0, `size` bytes.
static std::string make_index(const std::string &ekey16, uint32_t size) {
    std::string header;  // FILE_INDEX_HEADER_V2
    header += std::string("\x07\x00\x00\x00\x04\x05\x09\x1e", 8);
    header += std::string("\x00\x00\x00\x40\x00\x00\x00\x00", 8);  // MaxFileOffset = 1 << 30

    std::string entry = ekey16.substr(0, 9);  // FILE_EKEY_ENTRY
    entry += std::string(5, '\0');            // archive 0, offset 0
    put_be32(entry, size);

    uint32_t hash_high = 0, hash_low = 0;
    hashlittle2(entry.data(), entry.size(), &hash_high, &hash_low);

    std::string idx;
    put_le32(idx, header.size());  // guarded block 1: the header
    put_le32(idx, hashlittle(header.data(), header.size(), 0));
    idx += header;
    idx += std::string(8, '\0');  // padding after the header
    put_le32(idx, entry.size());  // guarded block 2: the entries
    put_le32(idx, hash_high);
    idx += entry;
    // Real index files continue after the entries (further blocks, page padding). Jenkins' hashlittle2 reads
    // whole 32-bit words, so the entry must not be the last bytes of the heap buffer.
    idx += std::string(8, '\0');
    return idx;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return -1;

    FuzzedDataProvider fdp(data, size);
    uint32_t content_size = fdp.ConsumeIntegral<uint16_t>();
    std::string build_extra = fdp.ConsumeRandomLengthString();
    std::string cdn_cfg = fdp.ConsumeRandomLengthString();
    std::string frame = fdp.ConsumeRemainingBytesAsString();  // type byte + body of the BLTE frame
    if (frame.empty())
        return -1;

    // BLTE with a one-frame table: header size 0x24, flags 0x0F, 1 frame {encoded size, content size, MD5}.
    std::string blte = "BLTE";
    put_be32(blte, 0x24);
    blte += std::string("\x0f\x00\x00\x01", 4);
    put_be32(blte, frame.size());
    put_be32(blte, content_size);
    blte += md5_raw(frame);
    blte += frame;

    // Header span in front of the BLTE data inside a data archive (BLTE_ENCODED_HEADER, 0x1E bytes).
    std::string ckey(16, '\x11'), ekey(16, '\x22');
    std::string span = ekey;
    put_le32(span, 0x1e + blte.size());
    span += std::string(0x1e - span.size(), '\0');
    std::string block = span + blte;

    std::string build_cfg = "encoding = " + hex(ckey) + " " + hex(ekey) + "\n" + build_extra;
    std::string build_key = hex(md5_raw(build_cfg));
    std::string cdn_key = hex(md5_raw(cdn_cfg));
    std::string info =
        "Branch!STRING:0|Active!DEC:1|Build Key!HEX:16|CDN Key!HEX:16|Install Key!HEX:16|Product!STRING:0\n"
        "us|1|" + build_key + "|" + cdn_key + "||wow\n";

    ScratchDir dir;
    if (!dir.ok())
        return -1;
    dir.write(".build.info", info);
    dir.write(config_path(build_key), build_cfg);
    dir.write(config_path(cdn_key), cdn_cfg);
    dir.write("Data/data/0000000001.idx", make_index(ekey, block.size()));
    dir.write("Data/data/data.000", block);

    HANDLE hStorage = nullptr;
    if (!CascOpenStorage(dir.path.c_str(), 0, &hStorage))
        return 0;

    walk_storage(hStorage);
    CascCloseStorage(hStorage);
    return 0;
}
