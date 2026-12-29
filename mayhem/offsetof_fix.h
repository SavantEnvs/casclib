// Force-included into the sanitized CascLib build (never edits upstream). CascPort.h defines FIELD_OFFSET
// with the null-pointer-member-access idiom `&((type *)0)->field` unless the macro already exists; UBSan's
// -fsanitize=null reports that idiom on every CascOpenStorage call, before any input is looked at. The
// compiler builtin computes the same constant without touching a null pointer.
#ifndef MAYHEM_OFFSETOF_FIX_H
#define MAYHEM_OFFSETOF_FIX_H
#define FIELD_OFFSET(type, field) ((int)__builtin_offsetof(type, field))
#endif
