#include <intrin.h>

#include "TrackMemory.h"
#include "End.h"
#include "Hash.h"
#include "StdLib.h"
#include "Utils.h"

/*******************************************************************
 * To avoid problems with function positioning, do not add any new
 * functions above this pragma directive.
********************************************************************/
#pragma code_seg(".text$c")

/**
 * Get the address of the calling function
 * 
 * Note: this function cannot be inlined by the compiler or we will 
 * not get the address we expect
 *
 * @return A pointer to the location in memory
*/
__declspec(noinline) void* GetLocation() {
    return _ReturnAddress();
}

/**
 * Find the address of the Process Environment Block (PEB)
 *
 * @return A pointer to the PEB
*/
_PPEB GetPEBAddress() {
#ifdef _WIN64
    return (_PPEB)__readgsqword(0x60);
#elif _WIN32
    return (_PPEB)__readfsdword(0x30);
#endif
}

/**
 * Determine the base address of whatever buffer we are loading
 *
 * Note: This function is to support x64/x86 Double Pulsar style loaders
 * 
 * @return The base address of the buffer
*/
ULONG_PTR FindBufferBaseAddress() {
#if _DEBUG
    return (ULONG_PTR)debug_dll;
#elif _WIN64
    // This will run when UDRL is an x64 prepended reflective loader
    return (ULONG_PTR)&LdrEnd + 1;
#elif _WIN32
    // This will run when UDRL is an x86 prepended reflective loader
    return (ULONG_PTR)((char*)LdrEnd() + 2);
#endif
}

/**
* Find a specific region within a ALLOCATED_MEMORY structure
*
* @param allocatedMemory A pointer to a ALLOCATED_MEMORY structure
* @param purpose An enum to indicate the desired memory region
* @return A pointer to the desired ALLOCATED_MEMORY_REGION structure
*/
PALLOCATED_MEMORY_REGION FindRegionByPurpose(PALLOCATED_MEMORY allocatedMemory, ALLOCATED_MEMORY_PURPOSE purpose) {
    for (int i = 0; i < sizeof(allocatedMemory->AllocatedMemoryRegions) / sizeof(ALLOCATED_MEMORY_REGION); i++) {
        if (allocatedMemory->AllocatedMemoryRegions[i].Purpose == purpose) {
            return &allocatedMemory->AllocatedMemoryRegions[i];
        }
    }
    return NULL;
}

/**
* Find a specific section within a ALLOCATED_MEMORY_REGION structure
*
* @param allocatedMemoryRegion A pointer to a ALLOCATED_MEMORY_REGION structure
* @param label An enum to indicate the desired section
* @return A pointer to the desired ALLOCATED_MEMORY_SECTION structure
*/
PALLOCATED_MEMORY_SECTION FindSectionByLabel(PALLOCATED_MEMORY_REGION allocatedMemoryRegion, ALLOCATED_MEMORY_LABEL label) {
    for (int i = 0; i < sizeof(allocatedMemoryRegion->Sections) / sizeof(ALLOCATED_MEMORY_SECTION); i++) {
        if (allocatedMemoryRegion->Sections[i].Label == label) {
            return &allocatedMemoryRegion->Sections[i];
        }
    }
    return NULL;
}

/**
* Check whether the .fptable section is present
*
* Note: The function pointer table section (.fptable) is
* part of the CRT in recent versions of the Windows 10 SDK
* (i.e 10.0.26100). As part of initialization, the CRT changes
* this section to PAGE_READONLY which means the ALLOCATED_MEMORY
* information is incorrect and inevitably causes the Sleepmask
* to crash. In this function, we find the section and change it
* to match the rest of the loaded DLL.
*
* @param allocatedMemoryRegion A pointer to the DLL's ALLOCATED_MEMORY_REGION structure
* @param memoryProtections The desired memory protections for the .fptable section
* @param winApis A pointer to a WINDOWSAPIS structure
*
* @return An FPTABLE_STATUS enum
*/
FPTABLE_STATUS FixFpTableSectionProtection(PALLOCATED_MEMORY_REGION allocatedMemoryRegion, DWORD memoryProtections, PWINDOWSAPIS winApis) {
    PALLOCATED_MEMORY_SECTION fpTableSection = FindSectionByLabel(allocatedMemoryRegion, LABEL_FPTABLE);
    if (fpTableSection == NULL) {
        PRINT("[*] .fptable section not found.\n");
        return FPTABLE_NOT_PRESENT;
    }
    PRINT("[+] .fptable section found.\n");
    DWORD oldProtect = 0;
    if (winApis->VirtualProtect(fpTableSection->BaseAddress, fpTableSection->VirtualSize, memoryProtections, &oldProtect)) {
        PRINT("[+] Updated .fptable section permissions\n");
        return FPTABLE_UPDATED;
    }
    PRINT("[-] Failed to update .fptable section permissions\n");

    return FPTABLE_UPDATE_FAILED;
}

/**
 * Copy the target DLL's PE header to a new location.
 *
 * @param srcImage A pointer to the base address of the target DLL
 * @param dstAddress A pointer to the start address of the DLL's new location in memory
 * @return A Boolean value to indicate success
*/
BOOL CopyPEHeader(ULONG_PTR srcImage, ULONG_PTR dstAddress) {
    PRINT("[+] Copying PE Header...\n");

    PIMAGE_NT_HEADERS ntHeader = (PIMAGE_NT_HEADERS)(srcImage + ((PIMAGE_DOS_HEADER)srcImage)->e_lfanew);
    PBYTE srcHeader = (PBYTE)srcImage;
    PBYTE dstHeader = (PBYTE)dstAddress;

    DWORD sizeOfHeaders = ntHeader->OptionalHeader.SizeOfHeaders;
    return _memcpy(dstHeader, srcHeader, sizeOfHeaders);
}

/**
 * Copy the target DLL's PE sections to a new location.
 *
 * @param srcImage A pointer to the base address of the target DLL
 * @param dstAddress A pointer to the start address of the DLL's new location in memory
 * @return A Boolean value to indicate success
*/
BOOL CopyPESections(ULONG_PTR srcImage, ULONG_PTR dstAddress) {
    PRINT("[+] Copying Sections...\n");

    PIMAGE_NT_HEADERS ntHeader = (PIMAGE_NT_HEADERS)(srcImage + ((PIMAGE_DOS_HEADER)srcImage)->e_lfanew);
    PBYTE srcHeader = (PBYTE)srcImage;
    PBYTE dstHeader = (PBYTE)dstAddress;

    // SectionHeader = the VA of the first section
    PIMAGE_SECTION_HEADER sectionHeader = (PIMAGE_SECTION_HEADER)((ULONG_PTR)&ntHeader->OptionalHeader + ntHeader->FileHeader.SizeOfOptionalHeader);

    // Itterate through all sections, loading them into memory.
    DWORD numberOfSections = ntHeader->FileHeader.NumberOfSections;

    while (numberOfSections--) {
        // dstSection is the VA for this section
        PBYTE dstSection = (PBYTE)dstAddress + sectionHeader->VirtualAddress;

        // srcSection if the VA for this sections data
        PBYTE srcSection = (PBYTE)srcImage + sectionHeader->PointerToRawData;

        // Copy the section over
        DWORD sizeOfData = sectionHeader->SizeOfRawData;
        if (!_memcpy(dstSection, srcSection, sizeOfData)) {
            return FALSE;
        }

        PRINT("\t[+] Copied Section: %s\n", sectionHeader->Name);
        // Get the VA of the next section
        sectionHeader++;
    }
    return TRUE;
}

/**
 * Copy a DLL to a new location and track its layout in the provided ALOCATED_MEMORY_REGION
 *
 * @param allocatedMemoryRegion A pointer to the relevant ALLOCATED_MEMORY_REGION
 * @param srcImage A pointer to the base address of the target DLL
 * @param dstAddress A pointer to the start address of the DLL's new location in memory
 * @param copyPEHeader An enum to indicate whether the PE header should be copied into memory
 * @param memoryProtections The protections of the memory allocation
 * @param mask An enum to indicate whether sections should be masked
 * @return A Boolean value to indicate success.
*/
BOOL CopyDllAndTrackMemory(PALLOCATED_MEMORY_REGION allocatedMemoryRegion, ULONG_PTR srcImage, ULONG_PTR dstAddress, COPY_PEHEADER copyPEHeader, DWORD memoryProtections, ALLOCATED_MEMORY_MASK_MEMORY_BOOL mask) {
    // Find the NT Header once.
    PIMAGE_NT_HEADERS ntHeader = (PIMAGE_NT_HEADERS)(srcImage + ((PIMAGE_DOS_HEADER)srcImage)->e_lfanew);

    // Only copy the PE header if required
    if (copyPEHeader) {
        CopyPEHeaderAndTrackMemory(allocatedMemoryRegion, srcImage, ntHeader, dstAddress, memoryProtections, mask);
    }

    CopyPESectionsAndTrackMemory(allocatedMemoryRegion, srcImage, ntHeader, dstAddress, memoryProtections, mask, copyPEHeader);

    return TRUE;

}

/**
 * Copy the target DLL's PE header and track it
 *
 * Note: This function saves the DLL's PE Header information to Beacon User Data as
 * part of copying it to memory. This information is required by the Sleepmask.
 *
 * @param allocatedMemoryRegion A pointer to the relevant ALLOCATED_MEMORY_REGION
 * @param srcImage A pointer to the base address of the target DLL
 * @param ntHeader A pointer to the target DLL's PE header
 * @param dstAddress A pointer to the start address of the DLL's new location in memory
 * @param memoryProtections The protections of the memory allocation
 * @param mask An enum to indicate whether sections should be masked
 * @return A Boolean value to indicate success
*/
BOOL CopyPEHeaderAndTrackMemory(PALLOCATED_MEMORY_REGION allocatedMemoryRegion, ULONG_PTR srcImage, PIMAGE_NT_HEADERS ntHeader, ULONG_PTR dstAddress, DWORD memoryProtections, ALLOCATED_MEMORY_MASK_MEMORY_BOOL mask) {
    PRINT("[+] Copying PE Header...\n");
    PBYTE srcHeader = (PBYTE)srcImage;
    PBYTE dstHeader = (PBYTE)dstAddress;
    DWORD sizeOfHeaders = ntHeader->OptionalHeader.SizeOfHeaders;

    // Save the memory information to Beacon user Data
    TrackAllocatedMemorySection(&allocatedMemoryRegion->Sections[0], ALLOCATED_MEMORY_LABEL::LABEL_PEHEADER, dstHeader, sizeOfHeaders, memoryProtections, mask);

    // Copy PE header into memory and return
    return _memcpy(dstHeader, srcHeader, sizeOfHeaders);
}

/**
 * Copy the target DLL's PE sections and track them
 *
 * Note: This function saves the DLL's section information to Beacon User Data as
 * part of copying them to memory. This information is required by the Sleepmask
 *
 * @param allocatedMemoryRegion A pointer to the relevant ALLOCATED_MEMORY_REGION
 * @param srcImage A pointer to the base address of the target DLL
 * @param ntHeader A pointer to the target DLL's PE header
 * @param dstAddress A pointer to the start address of the DLL's new location in memory
 * @param memoryProtections The protections of the memory allocation
 * @param mask An enum to indicate whether sections should be masked
 * @param copyPEHeader An enum to indicate whether the PE header should be copied into memory
 * @return A Boolean value to indicate success
*/
BOOL CopyPESectionsAndTrackMemory(PALLOCATED_MEMORY_REGION allocatedMemoryRegion, ULONG_PTR srcImage, PIMAGE_NT_HEADERS ntHeader, ULONG_PTR dstAddress, DWORD memoryProtections, ALLOCATED_MEMORY_MASK_MEMORY_BOOL mask, COPY_PEHEADER copyPeHeader) {
    PRINT("[+] Copying Sections...\n");
    PBYTE srcHeader = (PBYTE)srcImage;
    PBYTE dstHeader = (PBYTE)dstAddress;

    // SectionHeader = the VA of the first section
    PIMAGE_SECTION_HEADER sectionHeader = (PIMAGE_SECTION_HEADER)((ULONG_PTR)&ntHeader->OptionalHeader + ntHeader->FileHeader.SizeOfOptionalHeader);

    // Itterate through all sections, loading them into memory.
    DWORD numberOfSections = ntHeader->FileHeader.NumberOfSections;

    // Offset the section list if the PE header is copied
    int sectionCount = copyPeHeader ? 1 : 0;

    while (numberOfSections--) {
        // dstSection is the VA for this section
        PBYTE dstSection = (PBYTE)dstAddress + sectionHeader->VirtualAddress;

        // srcSection if the VA for this sections data
        PBYTE srcSection = (PBYTE)srcImage + sectionHeader->PointerToRawData;

        // Copy the section over
        DWORD sizeOfData = sectionHeader->SizeOfRawData;
        if (!_memcpy(dstSection, srcSection, sizeOfData)) {
            return FALSE;
        }
        
        // Save the relevant information to the ALLOCATED_MEMORY_SECTION entry
        TrackAllocatedMemorySection(&allocatedMemoryRegion->Sections[sectionCount], GetSectionLabelFromName(sectionHeader->Name), dstSection, sectionHeader->Misc.VirtualSize, memoryProtections, mask);

        PRINT("\t[+] Copied Section: %s\n", sectionHeader->Name);

        // Get the VA of the next section
        sectionHeader++;
        sectionCount++;
    }
    return TRUE;
}

/**
 * Resolve imported functions
 *
 * @param ntHeader A pointer to the target DLL 's ntHeader
 * @param dstAddress A pointer to the start address of the DLL's new location in memory
 * @param winApi A pointer to a structure of WINAPI pointers
*/
void ResolveImports(PIMAGE_NT_HEADERS ntHeader, ULONG_PTR dstAddress, PWINDOWSAPIS winApi) {
    PRINT("[*] Resolving Imports... \n");

    PIMAGE_DATA_DIRECTORY importDataDirectoryEntry = &(ntHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]);
    /**
    * We assume there is an import table to process
    * importDescriptor is the first importDescriptor entry in the import table
    */
    PIMAGE_IMPORT_DESCRIPTOR importDescriptor = (PIMAGE_IMPORT_DESCRIPTOR)(dstAddress + importDataDirectoryEntry->VirtualAddress);

    // Itterate through all imports
    while (importDescriptor->Name) {
        LPCSTR libraryName = (LPCSTR)(dstAddress + importDescriptor->Name);
        // Use LoadLibraryA to load the imported module into memory
        ULONG_PTR libraryBaseAddress = (ULONG_PTR)winApi->LoadLibraryA(libraryName);

        PRINT("[+] Loaded Module: %s\n", (char*)libraryName);

        // INT = VA of the Import Name Table (OriginalFirstThunk)
        PIMAGE_THUNK_DATA INT = (PIMAGE_THUNK_DATA)(dstAddress + importDescriptor->OriginalFirstThunk);
        // IAT = VA of the Import Address Table (FirstThunk)
        PIMAGE_THUNK_DATA IAT = (PIMAGE_THUNK_DATA)(dstAddress + importDescriptor->FirstThunk);

        // Itterate through all imported functions, importing by ordinal if no name present
        while (DEREF(IAT)) {
            // Sanity check INT as some compilers only import by FirstThunk
            if (INT && INT->u1.Ordinal & IMAGE_ORDINAL_FLAG) {
                // Get the VA of the modules NT Header
                PIMAGE_NT_HEADERS libraryPEHeader = (PIMAGE_NT_HEADERS)(libraryBaseAddress + ((PIMAGE_DOS_HEADER)libraryBaseAddress)->e_lfanew);

                PIMAGE_DATA_DIRECTORY exportDataDirectoryEntry = &(libraryPEHeader)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

                // Get the VA of the export directory
                PIMAGE_EXPORT_DIRECTORY exportDirectory = (PIMAGE_EXPORT_DIRECTORY)(libraryBaseAddress + exportDataDirectoryEntry->VirtualAddress);

                // Get the VA for the array of addresses
                ULONG_PTR addressArray = libraryBaseAddress + exportDirectory->AddressOfFunctions;

                // Use the import ordinal (- export ordinal base) as an index into the array of addresses
                addressArray += (IMAGE_ORDINAL(INT->u1.Ordinal) - exportDirectory->Base) * sizeof(DWORD);

                // Patch in the address for this imported function
                PRINT("\t[*] Ordinal: %d\tAddress: %p\n", INT->u1.Ordinal, libraryBaseAddress + DEREF_32(addressArray));
                DEREF(IAT) = libraryBaseAddress + DEREF_32(addressArray);
            }
            else {
                // Get the VA of this functions import by name struct
                PIMAGE_IMPORT_BY_NAME importName = (PIMAGE_IMPORT_BY_NAME)(dstAddress + DEREF(IAT));
                LPCSTR functionName = importName->Name;

                // Use GetProcAddress and patch in the address for this imported function
                ULONG_PTR functionAddress = (ULONG_PTR)winApi->GetProcAddress((HMODULE)libraryBaseAddress, functionName);
                PRINT("\t[*] Function: %s\tAddress: %p\n", (char*)functionName, functionAddress);
                DEREF(IAT) = functionAddress;
            }
            // Get the next imported function
            ++IAT;
            if (INT) {
                ++INT;
            }
        }
        // Get the next import
        importDescriptor++;
    }
    return;
}

/**
 * Calculate the base address delta and perform relocations
 *
 * @param ntHeader A pointer to the target DLL's ntHeader
 * @param dstAddress A pointer to the start address of the DLL's new location in memory
*/
void ProcessRelocations(PIMAGE_NT_HEADERS ntHeader, ULONG_PTR dstAddress) {
    PRINT("[*] Processing relocations... \n");

    // Calculate the base address delta
    ULONG_PTR delta = dstAddress - ntHeader->OptionalHeader.ImageBase;
    PRINT("[+] Delta: 0x%X \n", delta);

    PIMAGE_DATA_DIRECTORY relocDataDirectoryEntry = &ntHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    
    // Check if there are any relocations present
    if ((relocDataDirectoryEntry)->Size > 0) {
        // baseRelocation is the first entry (IMAGE_BASE_RELOCATION)
        PIMAGE_BASE_RELOCATION baseRelocation = (PIMAGE_BASE_RELOCATION)(dstAddress + relocDataDirectoryEntry->VirtualAddress);
        PRINT("[*] Base Relocation: %p\n", baseRelocation);

        // Determine the end of the .reloc section
        ULONG_PTR upperBounds = (ULONG_PTR)baseRelocation + (relocDataDirectoryEntry)->Size;
        
        // Itterate through all entries... (if the baseRelocation address is valid)
        while (baseRelocation) {
            // relocationBlock = the VA for this relocation block
            ULONG_PTR relocationBlock = (dstAddress + baseRelocation->VirtualAddress);
            PRINT("\t[*] Relocation Block: %p\n", relocationBlock);

            // relocationCount = number of entries in this relocation block
            ULONG_PTR relocationCount = (baseRelocation->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(IMAGE_RELOC);

            // relocation is the first entry in the current relocation block
            PIMAGE_RELOC relocation = (PIMAGE_RELOC)((ULONG_PTR)baseRelocation + sizeof(IMAGE_BASE_RELOCATION));

            // We itterate through all the entries in the current block...
            while (relocationCount--) {
                /**
                * PRINT("\t\t[*] Relocation - type: %x offset: %x\n", ((PIMAGE_RELOC)relocation)->type, ((PIMAGE_RELOC)relocation)->offset);
                * Perform the relocation, skipping IMAGE_REL_BASED_ABSOLUTE as required.
                * We dont use a switch statement to avoid the compiler building a jump table
                * which would not be very position independent!
                */
                if ((relocation)->type == IMAGE_REL_BASED_DIR64)
                    *(ULONG_PTR*)(relocationBlock + relocation->offset) += delta;
                else if (relocation->type == IMAGE_REL_BASED_HIGHLOW)
                    *(DWORD*)(relocationBlock + relocation->offset) += (DWORD)delta;
                else if (relocation->type == IMAGE_REL_BASED_HIGH)
                    *(WORD*)(relocationBlock + relocation->offset) += HIWORD(delta);
                else if (relocation->type == IMAGE_REL_BASED_LOW)
                    *(WORD*)(relocationBlock + relocation->offset) += LOWORD(delta);
                // Get the next entry in the current relocation block
                relocation++;
            }
            // Get the next entry in the relocation directory
            baseRelocation = (PIMAGE_BASE_RELOCATION)((ULONG_PTR)baseRelocation + baseRelocation->SizeOfBlock);

            // Check if the baseRelocation address is outsisde the .reloc section
            if ((ULONG_PTR)baseRelocation >= upperBounds) {
                // break out the loop to avoid a crash
                break;
            }
        }
    }
    return;
}

/**
 * Resolve .rdata information required by post exploitation DLLs
 *
 * @param srcImage A pointer to the base address of the target DLL
 * @param dstAddress A pointer to the start address of the DLL's new location in memory
 * @param rdata A pointer to RDATA_SECTION structure
 * @return A Boolean value to indicate success
*/
BOOL ResolveRdataSection(ULONG_PTR srcImage, ULONG_PTR dstAddress, PRDATA_SECTION rdata) {
    PRINT("[+] Resolving .rdata information...\n");

    PIMAGE_NT_HEADERS ntHeader = (PIMAGE_NT_HEADERS)(srcImage + ((PIMAGE_DOS_HEADER)srcImage)->e_lfanew);
    PBYTE srcHeader = (PBYTE)srcImage;
    PBYTE dstHeader = (PBYTE)dstAddress;

    // SectionHeader = the VA of the first section
    PIMAGE_SECTION_HEADER sectionHeader = (PIMAGE_SECTION_HEADER)((ULONG_PTR)&ntHeader->OptionalHeader + ntHeader->FileHeader.SizeOfOptionalHeader);

    // Itterate through all sections, loading them into memory.
    DWORD numberOfSections = ntHeader->FileHeader.NumberOfSections;

    while (numberOfSections--) {
        // Find .rdata section
        constexpr DWORD rdataHash = CompileTimeHash(".rdata");
        if (RunTimeHashUntilMaxLengthOrNull((char*)sectionHeader->Name, 8) == rdataHash) {
            // dstSection is the VA for this section
            PBYTE dstSection = (PBYTE)dstAddress + sectionHeader->VirtualAddress;

            rdata->start = (char*)dstSection;
            rdata->length = sectionHeader->SizeOfRawData;
            rdata->offset = ntHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].Size;
            return TRUE;
        }

        // Get the VA of the next section
        sectionHeader++;
    }
    return FALSE;
}
