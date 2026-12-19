#pragma once
#include <windows.h>
#include "LoaderTypes.h"
#include "TrackMemory.h"

/**
 * PIC String Macros
 * https://gist.github.com/EvanMcBroom/d7f6a8fe3b4d8f511b132518b9cf80d7
*/
#define PIC_STRING(NAME, STRING) constexpr char NAME[]{ STRING }
#define PIC_WSTRING(NAME, STRING) constexpr wchar_t NAME[]{ STRING }

typedef enum {
	FPTABLE_UPDATE_FAILED = -1,
	FPTABLE_NOT_PRESENT,
	FPTABLE_UPDATED
} FPTABLE_STATUS;

void* GetLocation();
_PPEB GetPEBAddress();
ULONG_PTR FindBufferBaseAddress();
BOOL CopyPEHeader(ULONG_PTR srcImage, ULONG_PTR dstAddress);
BOOL CopyPESections(ULONG_PTR srcImage, ULONG_PTR dstAddress);
BOOL CopyDllAndTrackMemory(PALLOCATED_MEMORY_REGION allocatedMemoryRegion, ULONG_PTR srcImage, ULONG_PTR dstAddress, COPY_PEHEADER copyPEHeader, DWORD memoryProtections, ALLOCATED_MEMORY_MASK_MEMORY_BOOL mask);
BOOL CopyPEHeaderAndTrackMemory(PALLOCATED_MEMORY_REGION allocatedMemoryRegion, ULONG_PTR srcImage, PIMAGE_NT_HEADERS ntHeader, ULONG_PTR dstAddress, DWORD memoryProtections, ALLOCATED_MEMORY_MASK_MEMORY_BOOL mask);
BOOL CopyPESectionsAndTrackMemory(PALLOCATED_MEMORY_REGION allocatedMemoryRegion, ULONG_PTR srcImage, PIMAGE_NT_HEADERS ntHeader, ULONG_PTR dstAddress, DWORD memoryProtections, ALLOCATED_MEMORY_MASK_MEMORY_BOOL mask, COPY_PEHEADER copyPeHeader);
void ResolveImports(PIMAGE_NT_HEADERS ntHeader, ULONG_PTR dstAddress, PWINDOWSAPIS winApi);
void ProcessRelocations(PIMAGE_NT_HEADERS ntHeader, ULONG_PTR dstAddress);
BOOL ResolveRdataSection(ULONG_PTR srcImage, ULONG_PTR dstAddress, PRDATA_SECTION rdata);
PALLOCATED_MEMORY_REGION FindRegionByPurpose(PALLOCATED_MEMORY allocatedMemory, ALLOCATED_MEMORY_PURPOSE purpose);
PALLOCATED_MEMORY_SECTION FindSectionByLabel(PALLOCATED_MEMORY_REGION allocatedMemoryRegion, ALLOCATED_MEMORY_LABEL label);
FPTABLE_STATUS FixFpTableSectionProtection(PALLOCATED_MEMORY_REGION allocatedMemoryRegion, DWORD memoryProtections, PWINDOWSAPIS winApis);