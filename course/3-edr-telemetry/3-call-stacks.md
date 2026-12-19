# Call Stacks

We briefly touched on call stacks when discussing direct and indirect syscalls, but the intention of this lesson is to provide a more complete explanation on what they are, and how they can be used for detecting malicious activity.  A stack is "last-in, first-out" (LIFO) structure where data is added with the `push` instruction, or removed with the `pop` instruction.

![image](image removed)

https://www.programiz.com/dsa/stack

The primary use of a call stack is for functions in a program to:

- Spill fast-call register values.
- Store local variables.
- Store return addresses.
- Pass additional arguments.

To demonstrate stack functionality, we're going to look at a simple program:

```c
#include <stdio.h>

int doMath(int a, int b, int c, int d, int e, int f)
{
    auto x = a + b + c;
    auto y = (x * e) / f;

    printf("x = %d, y = %d\n", x, y);

    return x - y;
}

int main()
{
    auto result = doMath(10, 11, 12, 13, 14, 15);
    printf("The result is: %d\n", result);

    return 0;
}
```

> [!INFO] Info
> If you want to follow along, make sure you compile the above in Debug mode.  This will prevent the compiler from optimizing the final assembly code, which makes it more difficult to compare against the original source.

## x64 calling convention

The x64 Application Binary Interface (ABI) uses a "fast-call" calling convention, where the first four scalar types (such as integers) are passed in the **RCX**, **RDX**, **R8**, and **R9** registers; and the first four non-scalar types (such floats and doubles) are passed in the XMM0L, XMM1L, XMM2L, and XMM3L registers.  Any additional arguments are passed via the stack.

Before a function is executed, the _caller_ is responsible for allocating at least 32-bytes of space on the stack for the _callee_ to save (or "spill") the values in these registers.  This is called the shadow (or home) space.  Each 8-byte "chunk" is reserved for each of the four fast-call registers.

```
[rsp+20h] <- for r9
[rsp+18h] <- for r8
[rsp+10h] <- for rdx
[rsp+08h] <- for rcx
```

RSP is the "register stack pointer" and always points to the lowest address of the active stack frame.  Stack operations are therefore based on relative offsets from RSP.  A stack "frame" is a region of the stack relevant to the currently executing function.  When a function is called, a new frame is setup to store that function's data such as local variables and the return address of the caller.  When the function returns, the frame is torn down.  The return address is always the first piece of data in the stack frame, which is implicitly pushed to the stack when a `call` instruction is executed.  If a function requires more than four arguments (or has arguments that cannot be passed via the fast-call registers), they are pushed onto the stack after the shadow region.

```
[rsp+30h] <- arg6
[rsp+28h] <- arg5
[rsp+20h] <- for r9
[rsp+18h] <- for r8
[rsp+10h] <- for rdx
[rsp+08h] <- for rcx
[rsp] <- return address
```

Functions return scalar values via the RAX register, and non-scalar types via XMM0.

## Function prologues

Functions have a "prologue" (and "epilogue") that are inserted by the compiler, with the instructions required to satisfy the ABI requirements.

#### main

The following shows the prologue for the _main_ function.  The instructions of interest are highlighted.

![image](image removed)

RBP and RDI are known as "nonvolatile" registers, which means the _callee_ (main) must preserve their current state and restore them before it returns.  It does this by pushing the values onto the stack (we'll see how they're restored in the function epilogue).  The next instruction, `sub rsp, 118h` is responsible for allocating enough space on the stack as required by _main_.

Since the stack grows backwards in memory, making RSP smaller actually makes the stack larger.  Of the 280 bytes being allocated here (118 in hex is 280 in decimal), 32 bytes are for the shadow space, and the remaining 248 bytes are for main's local variables (there's also a bit of padding to keep RSP 16-byte aligned).

_main_ doesn't need to spill any registers because no parameters were passed to it.

The following instructions show how _main_ goes about calling the _doMath_ function (this isn't part of the prologue anymore, but it's good to show because the _doMath_ prologue will make more sense).

![image](image removed)

Each parameter must be passed into a specific register and specific locations on the stack.  Argument 6 is moved onto the stack at rsp+28h and argument 5 onto the stack at rsp+20h.  The next arguments (4 to 1) are moved into the fast-call registers - R9, R8, RDX and RCX.

> [!INFO] Info
> Note that EDX and ECX are shown here instead of RDX and RCX.  This is because the program knows that these are only 32-bit integers so it doesn't need to use the full 64-bit registers, only the lower 32-bit ones.

Once the arguments are in place, the `call` instruction is used to execute the _doMath_ function.

#### doMath

The following is the prologue for the _doMath_ function:

![image](image removed)

The first thing the prologue does is to spill the arguments passed via the fast-call registers into the shadow stack space that was allocated by _main_.  When inside the _doMath_ function, RSP is pointing at the return address that was pushed onto the stack by the prior call instruction.  The prologue therefore spills these values onto the stack in-between the return address and where arguments 5 & 6 were stored by _main_.  And because of these additional 8 bytes (memory addresses are 8 bytes long in x64), arguments 5 & 6 are now at rsp+28h and +30h respectively from the perspective of the _doMath_ function.

The necessity of spilling arguments onto the stack becomes somewhat obvious when you realize that the fast-call registers often need to be reused by the function to performs its operations (like mathematics).  If it didn't spill the arguments being passed via these registers, then they'd be overwritten and lost.

After the fast-call registers have been spilled, it performs similar actions to main - it reserves the RBP and RDI registers on the stack and then increases the stack size even more for its own variables.

## Function epilogues

The function epilogue is another set of instructions inserted by the compiler, intended to correct the stack back to how it was before execution entered a function.

Both _main_ and _doMath_ increased the stack size by decreasing the stack pointer.  Therefore, they increase the stack pointer by the same account prior to returning to shrink the stack back down to the original size.  They will also execute the `pop` instruction to restore the values of nonvolatile registers, like RBP and RDI.  Finally, the `ret` instruction implicitly pops the return address off the stack, which is the last piece of data in a stack frame.

## Stack unwinding

Now that we have a fundamental understanding of the stack, we can talk about stack "unwinding".  This is where a process walks back over the frames on the stack at runtime, which is primarily used for exception handling.  If a function throws an exception, then the program begins to "unwind".  It will walk back over each frame on the stack, following each return address and cleaning up each frame, until it reaches a function that can catch and handle the exception or the program crashes (i.e. the exception is left unhandled).

If you've ever had a program crash on you and seen something like the following:

```
Unhandled Exception: System.NullReferenceException: Object reference not set to an instance of an object.
   at StackDemo.Program.DemoFunction3() in C:\StackDemo\Program.cs:line 35
   at StackDemo.Program.DemoFunction2() in C:\StackDemo\Program.cs:line 30
   at StackDemo.Program.DemoFunction1() in C:\StackDemo\Program.cs:line 25
   at StackDemo.Program.Main(String[] args) in C:\StackDemo\Program.cs:line 20
```

Then this is a text representation of stack unwinding.  It's useful for developers to see which function threw the exception and what the execution path was at the time.  In this example, we see that _Main_ called _DemoFunction1_, which called _DemoFunction2_, which called _DemoFunction3_ and it's this function that threw the exception.

The way x64 Windows performs stack unwinding is a bit (ok, very) complex.  There are several data structures that are stored in the _.pdata_ and _.xdata_ sections of a program which describe how each function effects the stack and registers.

- RUNTIME_FUNCTION
    These are tables containing entries for every function in the program that allocates stack space.  It holds each function's start address, end address, and an address to its `UNWIND_INFO` structure.
- UNWIND_INFO
    This structure contains information about how a function's prologue sets up the stack and where it spills fast-call registers.  It indicates whether the function has an exception handler (e.g. a try/catch) and if so, provides a pointer to that handler.  It also contains an array of `UNWIND_CODE` structures.
- UNWIND_CODE
    This structure is used to describe each operation in the function's prologue, e.g. push a nonvolatile register onto the stack, set the frame pointer, spill a register, etc.  This information is used to "undo" the operation when the stack is unwound.

To unwind the stack, [RtlLookupFunctionEntry](https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtllookupfunctionentry) returns a pointer to the RUNTIME_FUNCTION for the current instruction pointer (the RIP register).  This provides the address to the UNWIND_INFO and [RtlVirtualUnwind](https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtlvirtualunwind) then walks backwards through each UNWIND_CODE.  The program performs adjustments based on each unwind code and if an exception handler is present, it will invoke it.  The stack will continue to unwind until an exception is handled or the program crashes.

Security products can use stack unwinding in a way that allows them to analyse the origin of suspicious activity, such as API calls, without performing any of the associated stack clean up.  For example, if we have an executable that runs MessageBoxW, we can place a breakpoint and look at the stack frames right before that API is called.

```
0:000> bp User32!MessageBoxW
0:000> g
Breakpoint 0 hit

0:000> k
 # Child-SP          RetAddr               Call Site
00 00000092`f970fbd8 00007ff7`e0da101d     USER32!MessageBoxW
01 00000092`f970fbe0 00007ff7`e0da1039     StackDemo!demoFunction+0x1d
02 00000092`f970fc10 00007ff7`e0da1260     StackDemo!main+0x9
03 (Inline Function) --------`--------     StackDemo!invoke_main+0x22
04 00000092`f970fc40 00007ffa`c68ee8d7     StackDemo!__scrt_common_main_seh+0x10c
05 00000092`f970fc80 00007ffa`c78bc34c     KERNEL32!BaseThreadInitThunk+0x17
06 00000092`f970fcb0 00000000`00000000     ntdll!RtlUserThreadStart+0x2c
```

These frames reveal the proper execution flow of a process from _ntdll!RtlUserThreadStart_, through _StackDemo!main_, _StackDemo!demoFunction_ and finally _User32!MessageBoxW_.

This analysis is effective at identifying API calls that are made from implants and capabilities that are loaded into memory dynamically.  The following is a call stack of MessageBoxW being executed from a BOF via Cobalt Strike's Beacon:

```
0:002> k
 # Child-SP          RetAddr               Call Site
00 00000000`00daee68 00000000`0417003a     user32!MessageBoxW
01 00000000`00daee70 00000000`04171640     0x417003a
02 00000000`00daee78 00000000`041716cb     0x4171640
03 00000000`00daee80 0000008b`00000000     0x41716cb
04 00000000`00daee88 00000000`001466f0     0x0000008b`00000000
05 00000000`00daee90 00007ffa`c5a72e6f     0x1466f0
06 00000000`00daee98 00007ffa`c5a72e6f     user32!SLReplaceSel+0x193
07 00000000`00daeea0 00000000`33225278     user32!SLReplaceSel+0x193
08 00000000`00daeea8 00000000`00ebefe0     0x33225278
09 00000000`00daeeb0 00000000`00f2716b     0xebefe0
0a 00000000`00daeeb8 00000000`00000005     0xf2716b
0b 00000000`00daeec0 00000000`00000000     0x5
```

Because both Beacon and the BOF are loaded into memory regions that are allocated at runtime there is no associated unwind info, and execution appears to originate from these garbage memory addresses rather than from memory addresses that are backed by legitimate modules on disk.  These are not really legitimate stack frames either, they're just the unwind process reading data from the stack and interpreting them as such.

Some EDRs use this analysis to spot API calls being made from unbacked memory, or in the case of module stomping, APIs being called from memory backed by modules that wouldn't normally call those APIs.

## Clean stacks

We want to produce "clean" call stacks when executing malicious code to hide the fact they're originating from unbacked memory.  There are three places where this is most useful:

- Loaders
    Loaders are typically injected into unbacked memory as shellcode.  These loaders then need to allocate additional memory and load a capability into into it (such as Beacon or a post-ex DLL).  This requires the loader to call APIs like VirtualAlloc, VirtualProtect, and LoadLibrary.
- Post-ex
    Post-ex capabilities, whether they're implemented as reflective DLLs or BOFs, often need to call APIs to achieve their objective.  Beacon itself also needs to call APIs to function, such as InternetConnectA for its HTTP/S C2 channel.
- Sleeping
    Some security products actively hunt for Beacon's while they're in their sleep state (e.g. after calling Sleep or WaitForSingleObject).  Analysing those sleeping threads and seeing any that lead to unbacked memory will lead to the detection of your Beacon.

The rest of this lesson will provide an overview of two techniques for achieving clean call stacks.

### Call stack spoofing

Call stack spoofing is a technique where additional data is pushed onto the stack that look like legitimate stack frames, but are in fact fake.  If you hadn't noticed, the very first stack frame on a thread has a 0x0 return address because they obviously have to start and end somewhere.  There is nowhere to return to once a program terminates.

```
00000090`b72ffde0 00007ffb`2997c34c     KERNEL32!BaseThreadInitThunk+0x17
00000090`b72ffe10 00000000`00000000     ntdll!RtlUserThreadStart+0x2c
```

When the unwinding process sees a frame with a 0x0 return address, it assumes it's reached the end of the stack and won't perform any additional unwinding.  To push a fake frame that looks like a valid stack frame for _RtlUserThreadStart_, you would:

- Push 0x0 onto the stack.
- Increase the size of the stack by the size of a legitimate RtlUserThreadStart frame.
- Push the address of RtlUserThreadStart+0x2c onto the stack.

> [!INFO] Info
> The 0x2c offset is specific to my current version of Windows 11 and it does vary between Windows versions.  Using a different offset won't break anything but could potentially stand out as anomalous to an analyst.

This would result in a stack that resembles the following (calling MessageBoxW as an example):

```
000000bd`dc1df948 00007ffb`2997c34c     User32!MessageBoxW
000000bd`dc1df950 00000000`00000000     ntdll!RtlUserThreadStart+0x2c
000000bd`dc1dfad8 00007ff7`f036166c     <garbage>
000000bd`dc1dfb20 00007ffb`2997c34c     KERNEL32!BaseThreadInitThunk+0x17
000000bd`dc1dfb50 00000000`00000000     ntdll!RtlUserThreadStart+0x2c
```

However, because stack unwinding will terminate at the fake _RtlUserThreadStart_ frame, it would just appear like this, obscuring anything below it:

```
000000bd`dc1df948 00007ffb`2997c34c     User32!MessageBoxW
000000bd`dc1df950 00000000`00000000     ntdll!RtlUserThreadStart+0x2c
```

You can also push any number of frames to make the stack look even more legitimate, such as _BaseThreadInitThunk_.

Getting code execution back once the target API has been executed is the main challenge in regards to call stack spoofing.  A program will simply crash if it pops 0x0 off the stack and attempts to return to that address, so we need a way to save and restore the real return address in a way that's not visible on the stack.

The solution to this is a combination of nonvolatile registers and an appropriate jump-oriented programming (JOP) gadget.  Before pushing the 0x0 onto the stack, RSP will be pointing to your return address (the address you're trying to hide).  By popping that into a nonvolatile register, such as R12:R15, we guarantee that it will be preserved by any callee.

We also need a small routine that's responsible for clearing up the fake stack frames and then jumping to the address stored in whichever register you choose store the return address in.  The address of this routine is then stored in another nonvolatile register, such as RBX.

The final piece in this part of the puzzle is to find an appropriate "gadget frame".  This is done by finding the location of a DLL in memory, such as kernel32, and looking through its .text section for a byte pattern such as `0xff 0x23` - these are the x64 opcodes for `jmp qword ptr [rbx]`.  If you store the address to the cleanup routine in another register, like RDI, then you'd look for a jmp qword ptr [rdi] gadget (if one even exists).

You would then push one final fake stack frame whose return address is the address of this gadget.  When execution returns from target API, it will jump execution to the address stored in RBX (or whichever register/gadget you used), which is the address of your cleanup routine.  The cleanup routine clears the stack by removing the fake frames that you pushed; recover your saved return address and then jumps to it, completing the chain.

![image](image removed)

A good project that you can look at is [CallStackSpoofer](https://github.com/HulkOperator/CallStackSpoofer) by [HulkOperator](https://x.com/HulkOperator).  My recommendation is to download, review it, and play with it in the Visual Studio debugger.

## API proxying

Another technique for achieving a clean call stack is to get something else to execute a target API on our behalf.  This can be done via functions that provide a means of executing a user-supplied 'callback'.  However, not all callbacks are appropriate as many still execute within the calling thread. We therefore need a function whose callbacks execute in an entirely different thread to our own, and that also allows us to pass the provided arguments through to the target API.

[Chetan Nayak](https://0xdarkvortex.dev/about/) [published](https://github.com/paranoidninja/Proxy-Function-Calls-For-ETwTI) one such solution that leverages _TpAllocWork_, _TpPostWork_, and _TpReleaseWork_.  The callback passed to TpAllocWork is a custom assembly stub that sets up the CPU registers and call stack as required by the target APIs, and then jumps to it.

This produces a call stack that legitimately starts at RtlUserThreadStart and goes via TppWorkerThread.

![image](image removed)

This is a nice technique because it doesn't involve having to search for a suitable gadget or craft fake frames on the stack, but it does prevent you from reading the return value of the API call.  It's therefore much more suitable for Nt* APIs, where the required output is written into a pointer, rather than returned in EAX.
