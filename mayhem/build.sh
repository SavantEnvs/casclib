#!/usr/bin/env bash
#
# mayhem/build.sh — builds CascLib sanitized + DWARF 3 into a static library, links each libFuzzer harness
# (and its -standalone reproducer) against it, and builds the selftest against a NORMAL-flags build of the
# same sources. Compiles the sources directly (the list is CMakeLists.txt's SRC_FILES, with the bundled zlib):
# no network, no fetched dependency, safe to re-run.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

CXX_SRCS="
src/common/Common.cpp src/common/Directory.cpp src/common/Csv.cpp src/common/FileStream.cpp
src/common/FileTree.cpp src/common/ListFile.cpp src/common/Mime.cpp src/common/RootHandler.cpp
src/common/Sockets.cpp src/hashes/md5.cpp src/hashes/sha1.cpp
src/overwatch/apm.cpp src/overwatch/cmf.cpp src/overwatch/aes.cpp
src/CascDecompress.cpp src/CascDecrypt.cpp src/CascDumpData.cpp src/CascFiles.cpp src/CascFindFile.cpp
src/CascIndexFiles.cpp src/CascOpenFile.cpp src/CascOpenStorage.cpp src/CascReadFile.cpp
src/CascRootFile_Diablo3.cpp src/CascRootFile_Install.cpp src/CascRootFile_MNDX.cpp src/CascRootFile_Text.cpp
src/CascRootFile_TVFS.cpp src/CascRootFile_OW.cpp src/CascRootFile_WoW.cpp"
C_SRCS="
src/jenkins/lookup3.c src/zlib/adler32.c src/zlib/crc32.c src/zlib/inffast.c src/zlib/inflate.c
src/zlib/inftrees.c src/zlib/zutil.c"
DEFS="-DCASCLIB_NO_AUTO_LINK_LIBRARY -DCASCLIB_NODEBUG"

# build_lib <dir> <flags>: compile every source with <flags> into <dir>/libcasc.a
build_lib() {
  local dir="$1" flags="$2" objs=() s o
  mkdir -p "$dir/obj"
  for s in $CXX_SRCS; do
    o="$dir/obj/$(echo "${s%.cpp}" | tr / _).o"; objs+=("$o")
    # Every library file: -fno-sanitize=alignment. CascLib parses on-disk structures by casting a byte offset in
    # a file buffer to a struct pointer (e.g. FILE_CKEY_ENTRY after a variable-length ESpec string), which
    # UBSan reports on every valid manifest; x86-64 loads them fine. ASan (overreads) and every other UBSan check
    # stay on.
    extra=""
    [[ "$flags" == *-fsanitize* ]] && extra="-fno-sanitize=alignment"
    # CascFiles.cpp: FetchCascFile() passes a NULL extension to CASC_PATH::AppendString(), whose
    # `szString + nMaxchars` is then NULL + 0x10000 (src/common/Path.h:172). Harmless (the next line tests
    # szString), but it fires on every config-file load of a valid storage. Relax only this one check, only
    # for this one file; ASan and every other UBSan check stay on and halting.
    [ "$s" = src/CascFiles.cpp ] && [[ "$flags" == *-fsanitize* ]] && extra="$extra -fno-sanitize=pointer-overflow"
    echo "$CXX $flags $extra $DEFS -c $s -o $o"
  done > "$dir/cmds.txt"
  for s in $C_SRCS; do o="$dir/obj/$(echo "${s%.c}" | tr / _).o"; objs+=("$o"); echo "$CC $flags $DEFS -c $s -o $o"; done >> "$dir/cmds.txt"
  xargs -P "$MAYHEM_JOBS" -I{} sh -c '{}' < "$dir/cmds.txt"
  rm -f "$dir/libcasc.a"
  ${AR:-ar} rcs "$dir/libcasc.a" "${objs[@]}"
}

# 1) sanitized + DWARF-3 library and the fuzz harnesses
# -fsanitize=fuzzer-no-link: SanCov edge instrumentation on the library and harness (else edges=0)
FUZZ_FLAGS="-O1 $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
# FIELD_OFFSET: see mayhem/offsetof_fix.h (UBSan flags upstream's null-pointer offsetof idiom on every open)
build_lib mayhem/build-fuzz "$FUZZ_FLAGS -include $SRC/mayhem/offsetof_fix.h"

$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o mayhem/build-fuzz/standalone_main.o
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o mayhem/build-fuzz/lsan_off.o

for h in fuzz_load fuzz_storage fuzz_csv; do
  $CXX $FUZZ_FLAGS $DEFS -Isrc -Imayhem -c "mayhem/$h.cpp" -o "mayhem/build-fuzz/$h.o"
  $CXX $FUZZ_FLAGS $LIB_FUZZING_ENGINE "mayhem/build-fuzz/$h.o" mayhem/build-fuzz/lsan_off.o \
       mayhem/build-fuzz/libcasc.a -o "/mayhem/$h"
  $CXX $FUZZ_FLAGS "mayhem/build-fuzz/$h.o" mayhem/build-fuzz/standalone_main.o mayhem/build-fuzz/lsan_off.o \
       mayhem/build-fuzz/libcasc.a -o "/mayhem/$h-standalone"
done

# 2) the test suite, with the project's NORMAL flags (no sanitizers)
build_lib mayhem/build-test "-O2 $COVERAGE_FLAGS"
$CXX -O2 $COVERAGE_FLAGS $DEFS -Isrc mayhem/selftest.cpp mayhem/build-test/libcasc.a -o /mayhem/casc-selftest
