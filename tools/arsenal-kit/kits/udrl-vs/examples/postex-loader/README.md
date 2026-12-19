# Post Exploitation Loader Example

This example demonstrates a User-Defined Reflective Loader for Cobalt Strike's
Post Exploitation DLLs.

## Quick Start Guide

To get started, use the instructions in the UDRL-VS project README as well as the 
information provided below.

### Debug DLLs

Exporting a raw Post Exploitation DLL is not a practical option. For debugging 
purposes, it is highly advisable to utilize a 'dummy' DLL. As an illustration, the 
following code provides a straightforward DLL implementation that displays all 
information passed to the loader.

```c++
#include <Windows.h>
#include <cstdio>

typedef struct {
    char* start;
    DWORD  length;
    DWORD  offset;
} RDATA_SECTION;


BOOL APIENTRY DllMain( HMODULE hModule,
                       DWORD  ul_reason_for_call,
                       LPVOID lpReserved
                     )
{
    RDATA_SECTION* rdata = (RDATA_SECTION*)lpReserved;
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
        printf("DLL_PROCESS_ATTACH:\n");
        printf("\tDLL Base Address: %p\n", hModule);
        printf("\trdata.start  %p\n", rdata->start);
        printf("\trdata.length %i\n", rdata->length);
        printf("\trdata.offset %i\n", rdata->offset);
        break;
    case DLL_THREAD_ATTACH:
        break;
    case DLL_THREAD_DETACH:
        break;
    case DLL_PROCESS_DETACH:
        break;
    case 4:
        printf("Reason 4:\n");
        printf("\tLoader Base Address: %p\n", hModule);
        printf("\tLoader Argument:     %p\n", lpReserved);
        break;
    }
    return TRUE;
}
```

## Modifications

You're encouraged to make modifications to this code and use them in your
engagements. Do not redistribute this source code. It is not open source. It
is provided as a benefit to licensed Cobalt Strike users.

## License

This code is subject to the end user license agreement for Cobalt Strike. The
complete license agreement is at:

https://www.cobaltstrike.com/license

This code is subject to the license for the Reflective loader project by
Stephen Fewer. The complete license is at:

https://github.com/stephenfewer/ReflectiveDLLInjection/blob/master/LICENSE.txt
