# Loader Modularity

Crystal Palace allows you to build your loaders out of modular components, which provides more flexibility compared to throwing everything into a single .c file.  The two main commands that enable this are `merge` and `mergelib`.

## merge

A good candidate for merging are the 'resolve' services that the loader will use to resolve Windows APIs.  For example, we could create _services.c_ and populate it with the resolve functions for the loader:

```c
#include <windows.h>
#include "tcg.h"

DECLSPEC_IMPORT HMODULE WINAPI KERNEL32$GetModuleHandleA ( LPCSTR );

/**
 * This function is used to locate functions in
 * modules that are loaded by default (K32 & NTDLL)
 */
FARPROC resolve ( DWORD mod_hash, DWORD func_hash )
{
    HANDLE module = findModuleByHash ( mod_hash );
    return findFunctionByHash ( module, func_hash );
}

/**
 * This function is used to load and/or locate functions
 * in modules that are not loaded by default.
 */
FARPROC resolve_ext ( char * mod_name, char * func_name )
{
    HANDLE module = KERNEL32$GetModuleHandleA ( mod_name );

    if ( module == NULL ) {
        module = LoadLibraryA ( mod_name );
    }

    return GetProcAddress ( module, func_name );
}
```

services.c

Modify the Makefile so that it builds _loader.c_ and _services.c_ into two separate COFFs:

```bash
bin/loader.x64.o: bin
	$(CC_64) -DWIN_X64 -shared -Wall -Wno-pointer-arith -c src/loader.c   -o bin/loader.x64.o
	$(CC_64) -DWIN_X64 -shared -Wall -Wno-pointer-arith -c src/services.c -o bin/services.x64.o
```

Makefile

Then in the spec file, we read the loader COFF and turn it into PIC; then load the services COFF and merge it into the same PIC:

```bash
x64:
    load "bin/loader.x64.o"    # read the loader COFF
        make pic +gofirst      # turn it into PIC

    load "bin/services.x64.o"  # load the services COFF
        merge                  # merge it into the loader PIC

    dfr "resolve" "ror13" "KERNEL32, NTDLL"  # default resolve func
    dfr "resolve_ext" "strings"              # extra resolve func

    mergelib "../libtcg.x64.zip"             # merge the libtcg

    push $DLL
        link "dll"

    export
```

loader.spec

## mergelib

The mergelib commands works like merge, but acts on an entire ZIP folder, which can contain multiple COFF files.  Libraries are useful because it allows you to easily re-use common functionality across multiple projects.  The shared TCG library is obviously a good candidate, as it provides functionality for loading DLLs.

The Makefile for a library is 99% identical to the Makefile shown thus far - the only addition is a line to zip the COFFs.  This is part of the Makefile for libtcg:

```
libtcg.x64.zip: bin
	$(CC_64) -DWIN_X64 -shared -masm=intel -Wall -Wno-pointer-arith -c src/loaddll.c     -o bin/loaddll.x64.o
	$(CC_64) -DWIN_X64 -shared -masm=intel -Wall -Wno-pointer-arith -c src/resolve_eat.c -o bin/resolve_eat.x64.o
	$(CC_64) -DWIN_X64 -shared -masm=intel -Wall -Wno-pointer-arith -c src/picorun.c     -o bin/picorun.x64.o
	$(CC_64) -DWIN_X64 -shared -masm=intel -Wall -Wno-pointer-arith -c src/debug.c       -o bin/debug.x64.o
	$(CC_64) -DWIN_X64 -shared -masm=intel -Wall -Wno-pointer-arith -c src/util.c        -o bin/util.x64.o
	zip -q -j libtcg.x64.zip bin/*.x64.o
```

To use a library, simple copy the ZIP file to a directory that makes sense and then include it (via a relative path) in your spec file:

```
mergelib "../libtcg.x64.zip"
```

## Spec files

Crystal Palace spec files can also run other spec files, which helps keep your projects more modular.  For example, we could extract commands related to the resolve services like this:

```
x64:
    load "bin/services.x64.o"
        merge

    mergelib "../libtcg.x64.zip"

    dfr "resolve" "ror13" "KERNEL32, NTDLL"
    dfr "resolve_ext" "strings"
```

services.spec

The services spec can then be run from the loader spec:

```
x64:
    load "bin/loader.x64.o"
        make pic +gofirst

    run "services.spec"  # run the services spec

    push $DLL
        link "dll"

    export
```

loader.spec
