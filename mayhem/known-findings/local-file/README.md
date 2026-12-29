Dropped target `local-file` (CascOpenLocalFile + CascReadFile on a standalone BLTE file).

`OpenLocalFile` (src/CascOpenFile.cpp:232) allocates the span list with `CascNewStr`, which uses `CASC_ALLOC`
(malloc), and frees it with `delete [] szSpanList` (src/CascOpenFile.cpp:270). ASan aborts with
`alloc-dealloc-mismatch (malloc vs operator delete [])` on every call, for every input, before any BLTE data is
read. `fuzz_localfile.cpp` is the harness; `crash-any-input` is the smallest input (any input crashes).
