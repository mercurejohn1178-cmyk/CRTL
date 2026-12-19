# Optimizations & Obfuscations

Crystal Palace has built-in capabilities to provide link-time optimization, code mutations, and function reordering to the PIC that it produces.  These can be enabled using the `+optimize`, `+mutate`, and `+disco` options in a spec file.

Let's use the `disassemble` command in the loader spec file to demonstrate how some of these work.

```bash
x64:
	load "bin/loader.x64.o"
		make pic +gofirst

    run "services.spec"

	disassemble "out.txt"  # disassemble loader PIC and save as out.txt

	push $DLL
		link "dll"

	export
```

Since we're currently only specifying the `+gofirst` option, the disassembly output shows us that this is indeed the first function in the PIC.

```
0000000000000000 <go>
0000000000000167 <resolve>
0000000000000198 <loaderStart>
00000000000001A5 <fix_section_permissions>
0000000000000370 <findModuleByHash>
0000000000000463 <findFunctionByHash>
0000000000000590 <GetDataDirectory>
00000000000005B3 <ProcessRelocation>
0000000000000757 <ProcessRelocations>
00000000000007F7 <ProcessImport>
0000000000000901 <ProcessImports>
0000000000000975 <LoadSections>
0000000000000A74 <ParseDLL>
0000000000000ABE <EntryPoint>
0000000000000AE0 <SizeOfDLL>
0000000000000AF5 <LoadDLL>
0000000000000B43 <dprintf>
0000000000000CDB <PicoEntryPoint>
0000000000000D0A <PicoCodeSize>
0000000000000D1A <PicoDataSize>
0000000000000D2B <PicoLoad>
```

## Code optimization

However, we also see functions that we're not even using, like _dprintf_, _PicoEntryPoint_, and _PicoLoad_.  These functions are included with the shared library, but since we're not using them, they're making our PIC larger than it needs to be and increasing its detection surface.  The +optimize option can be added (`make pic +gofirst +optimize`), and Crystal Palace will remove any code that is not actively being used by the loader.

```
0000000000000000 <go>
0000000000000167 <resolve>
0000000000000198 <loaderStart>
00000000000001A5 <fix_section_permissions>
0000000000000370 <findModuleByHash>
0000000000000463 <findFunctionByHash>
0000000000000590 <GetDataDirectory>
00000000000005B3 <ProcessRelocation>
0000000000000757 <ProcessRelocations>
00000000000007F7 <ProcessImport>
0000000000000901 <ProcessImports>
0000000000000975 <LoadSections>
0000000000000A74 <ParseDLL>
0000000000000ABE <EntryPoint>
0000000000000AE0 <SizeOfDLL>
0000000000000AF5 <LoadDLL>
```

## Function reordering

The order of functions in the COFF is determined by the compiler, and they'll pretty much always be the same.  The `+disco` option tells Crystal Palace to randomize the order of the functions in the final PIC.

```
0000000000000000 <go>
0000000000000167 <ProcessImports>
00000000000001DB <loaderStart>
00000000000001E8 <LoadDLL>
0000000000000236 <GetDataDirectory>
0000000000000259 <ProcessRelocation>
00000000000003FD <LoadSections>
00000000000004FC <findFunctionByHash>
0000000000000629 <ProcessImport>
0000000000000733 <fix_section_permissions>
00000000000008FE <findModuleByHash>
00000000000009F1 <ParseDLL>
0000000000000A3B <SizeOfDLL>
0000000000000A50 <ProcessRelocations>
0000000000000AF0 <resolve>
0000000000000B21 <EntryPoint>
```

The only function it won't reorder is _go_, as this is pinned by the `+gofirst` option.

## Code mutation

The `+mutate` option tells Crystal Palace to mutate the final assembly code inside each function.  For example, the source code for _SizeofDLL_ just returns the _SizeOfImage_ field from the parsed PE header.

```c
DWORD SizeOfDLL(DLLDATA * data) {
    return data->OptionalHeader->SizeOfImage;
}
```

The disassembly for which looks like this:

```
0000000000000A3B <SizeOfDLL>:
0000000000000A3B 55                   push      %rbp
0000000000000A3C 4889E5               mov       %rsp,%rbp
0000000000000A3F 48894D10             mov       %rcx,0x10(%rbp)
0000000000000A43 488B4510             mov       0x10(%rbp),%rax
0000000000000A47 488B4010             mov       0x10(%rax),%rax
0000000000000A4B 8B4038               mov       0x38(%rax),%eax
0000000000000A4E 5D                   pop       %rbp
0000000000000A4F C3                   ret
```

After code mutations have been enabled, it outputs something more like this:

```
000000000000022B <SizeOfDLL>:
000000000000022B 55                   push      %rbp
000000000000022C 4889E5               mov       %rsp,%rbp
000000000000022F 4157                 push      %r15
0000000000000231 4C8D7D00             lea       (%rbp),%r15
0000000000000235 49894F10             mov       %rcx,0x10(%r15)
0000000000000239 415F                 pop       %r15
000000000000023B 488D45C0             lea       -0x40(%rbp),%rax
000000000000023F 488B4050             mov       0x50(%rax),%rax
0000000000000243 488D40D8             lea       -0x28(%rax),%rax
0000000000000247 488B4038             mov       0x38(%rax),%rax
000000000000024B 8B4038               mov       0x38(%rax),%eax
000000000000024E 5D                   pop       %rbp
000000000000024F C3                   ret
```

The final assembly code that you end up with will be different every time, which makes it difficult for static signatures to target your loader, but there are two downsides.  The first is that it makes your PIC larger (anywhere from 20 to 90%); the second is that it can break functionality if the code inside any of your functions has to be very specific.
