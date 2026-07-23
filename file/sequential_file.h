#pragma once

// Adapted from the GPLv3 flipperzero-wifi-marauder companion app by 0xchocolate.

#include <storage/storage.h>

// Resolve a non-colliding path of the form "<dir>/<prefix>_<n>.<extension>".
// Caller owns the returned string (free()).
char* sequential_file_resolve_path(
    Storage* storage,
    const char* dir,
    const char* prefix,
    const char* extension);

// Open the next sequential file for writing (FSOM_CREATE_ALWAYS).
bool sequential_file_open(
    Storage* storage,
    File* file,
    const char* dir,
    const char* prefix,
    const char* extension);
