# Kernel Callbacks

The API hooking lesson explained that user mode APIs transition into the kernel using the `syscall` instruction, and that this is where most of the real work for a given function is done.  The kernel also exposes a means for other kernel mode drivers to receive notifications when certain events are occurring.  These include when a process is being created, a DLL is being loaded into a process, a handle is being opened or duplicated, a new thread is being created, and a registry key is being set.

The interesting aspect about these callbacks is that they're not just "read only" notifications that something has happened - they can actually influence and change the outcome.

## PsSetCreateProcessNotifyRoutineEx

A driver can use [PsSetCreateProcessNotifyRoutineEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex) to register a callback to receive notifications when processes are created or exited.

```c
#include "driver.h"

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    NTSTATUS status;

    status = PsSetCreateProcessNotifyRoutineEx(
    	PcreateProcessNotifyRoutineEx,
        TRUE);

    ...

    return status;
}

void PcreateProcessNotifyRoutineEx(
    _Inout_     PEPROCESS               Process,
    _In_        HANDLE                  ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO  CreateInfo
)
{
    ...
}
```

The callback routine receives a pointer to the [EPROCESS](https://www.vergiliusproject.com/kernels/x64/windows-11/24h2/_EPROCESS) structure of the starting process.  The driver could inspect this structure and prevent it from being allowed to start by setting the _CreationStatus_ member of `PPS_CREATE_NOTIFY_INFO` to a non-success NTSTATUS value, such as 'access denied'.

```
CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
```

This is used by the Windows Defender driver to inspect the command line arguments of a starting process, and block techniques such as named pipe impersonation and the scheduled task silent cleanup UAC bypass.

```
beacon> pth foo\bar 00000000000000000000000000000000

user	: bar
domain	: foo
program	: C:\WINDOWS\system32\cmd.exe /c echo 7410b8d94a2 > \\.\pipe\8ab6cc
impers.	: no
NTLM	: 00000000000000000000000000000000

ERROR kuhl_m_sekurlsa_pth ; CreateProcessWithLogonW (0x00000005)
```

![image](image removed)

This is why the error code returned is often 5 - access denied on APIs like CreateProcessWithLogonW.

The [PsSetCreateThreadNotifyRoutineEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreatethreadnotifyroutineex) and [PsSetLoadImageNotifyRoutineEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetloadimagenotifyroutineex) functions can be used to register similar callbacks for when a new thread is created or deleted; and when an image is mapped into memory.

The callback information for each of these are kept in their own tables, at `nt!PspCreateProcessNotifyRoutine`, `nt!PspCreateThreadNotifyRoutine`, and `nt!PspLoadImageNotifyRoutine` respectively.

Let's have a look at the table for PspCreateProcessNotifyRoutine.

```
lkd> dp nt!PspCreateProcessNotifyRoutine
fffff804`b0b04b80  ffffbf0f`e4dfb52f ffffbf0f`e823bb5f
fffff804`b0b04b90  ffffbf0f`e823b82f ffffbf0f`e823b8ef
fffff804`b0b04ba0  ffffbf0f`e823b64f ffffbf0f`e84e888f
fffff804`b0b04bb0  ffffbf0f`e84e8c1f ffffbf0f`e84e7c5f
fffff804`b0b04bc0  ffffbf0f`e9fbf15f ffffbf0f`ea68da5f
fffff804`b0b04bd0  ffffbf0f`eb37df5f ffffbf0f`eb375cdf
fffff804`b0b04be0  00000000`00000000 00000000`00000000
fffff804`b0b04bf0  00000000`00000000 00000000`00000000
```

Each address that you see above is a pointer to an undocumented structure called `_EX_CALLBACK_ROUTINE_BLOCK`, which looks like this:

```c
typedef struct _EX_CALLBACK_ROUTINE_BLOCK {
    EX_RUNDOWN_REF RundownProtect;
    PEX_CALLBACK_FUNCTION Function;
    PVOID Context;
} EX_CALLBACK_ROUTINE_BLOCK, *PEX_CALLBACK_ROUTINE_BLOCK;
```

Each table can hold up to 64 entries, so this is the callback limit.  To inspect a given callback routine block, we have to knock off the least significant bit from the pointer.  Let's take the second entry, **ffffbf0f`e823bb5f**.

```
lkd> dq (ffffbf0f`e823bb5f & 0xfffffffffffffff0)
ffffbf0f`e823bb50  00000000`00000020 fffff804`42fdaa60
ffffbf0f`e823bb60  00000000`00000006 [...snip...]
```

In this output, **fffff804`42fdaa60** is the memory address of the callback function itself.  The `lm` command in WinDbg tells us that this belongs to the **WdFilter** module, which is Windows Defender's driver.

```
lkd> lm a fffff804`42fdaa60
Browse full module list
start             end                 module name
fffff804`42f80000 fffff804`4301b000   WdFilter   (deferred)
```

The most common way to disable a process callback is simply to remove the entry from the PspCreateProcessNotifyRoutine table by overwriting the pointer to the callback routine block with zeros.

```
lkd> ep fffff804`b0b04b88 0
lkd> dp nt!PspCreateProcessNotifyRoutine
fffff804`b0b04b80  ffffbf0f`e4dfb52f 00000000`00000000
fffff804`b0b04b90  ffffbf0f`e823b82f ffffbf0f`e823b8ef
fffff804`b0b04ba0  ffffbf0f`e823b64f ffffbf0f`e84e888f
fffff804`b0b04bb0  ffffbf0f`e84e8c1f ffffbf0f`e84e7c5f
fffff804`b0b04bc0  ffffbf0f`e9fbf15f ffffbf0f`ea68da5f
fffff804`b0b04bd0  ffffbf0f`eb37df5f ffffbf0f`eb375cdf
```

Now this callback function will not be executed when a relevant event is occurring.

> [!INFO] Info
> The PspCreateThreadNotifyRoutine and PspLoadImageNotifyRoutine tables work in the same way, so we don't need to explicitly walk through them.

## ObRegisterCallbacks

[ObRegisterCallbacks](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obregistercallbacks) can be used to receive notification of handle operations, e.g. when one process opens a handle to another process.  These callbacks allow a driver to register both "pre" and "post" operation routines, i.e. a notification before the event is completed and another notification after it has completed.

The pre-process callback routine receives a `POB_PRE_OPERATION_INFORMATION` structure, which contains the requested `ACCESS_MASK` for the handle.  The driver can do a check to see if the target process is considered sensitive, such as LSASS, and strip out privileges like `PROCESS_VM_READ` so that the resulting handle cannot be used to read the processes' memory.

```c
OB_PREOP_CALLBACK_STATUS
PobPreOperationCallback(
	_In_ PVOID RegistrationContext,
	_In_ POB_PRE_OPERATION_INFORMATION OperationInformation
)
{
	...

	ACCESS_MASK requested = OperationInformation->Parameters->CreateHandleInformation.OriginalDesiredAccess;

	if (requested & 0x0010) {
		OperationInformation->Parameters->CreateHandleInformation.DesiredAccess = requested &= ~0x0010;
	}

    ...

	return OB_PREOP_SUCCESS;
}
```

ObTypeIndexTable is a table that contains pointers to structures that describe different types of objects.  This structure is just called `_OBJECT_TYPE`.

```
lkd> dp nt!ObTypeIndexTable
fffff804`b0bc6800  00000000`00000000 ffffe400`d7db9000
fffff804`b0bc6810  ffffbf0f`e4691d90 ffffbf0f`e4698090
fffff804`b0bc6820  ffffbf0f`e46adea0 ffffbf0f`e4698b90
fffff804`b0bc6830  ffffbf0f`e4689080 ffffbf0f`e469c650
fffff804`b0bc6840  ffffbf0f`e468b450 ffffbf0f`e4695dc0
fffff804`b0bc6850  ffffbf0f`e4689810 ffffbf0f`e468e9e0
fffff804`b0bc6860  ffffbf0f`e468eb50 ffffbf0f`e469d3f0
fffff804`b0bc6870  ffffbf0f`e469d560 ffffbf0f`e46a8980
```

For example, **ffffbf0fe468b450** is a pointer to an _OBJECT_TYPE structure that describes a process.

```
lkd> dt nt!_OBJECT_TYPE ffffbf0f`e468b450
   +0x000 TypeList         : _LIST_ENTRY [ 0xffffbf0f`e468b450 - 0xffffbf0f`e468b450 ]
   +0x010 Name             : _UNICODE_STRING "Process"
   +0x020 DefaultObject    : (null)
   +0x028 Index            : 0x8 ''
   +0x02c TotalNumberOfObjects : 0x91
   +0x030 TotalNumberOfHandles : 0x64c
   +0x034 HighWaterNumberOfObjects : 0xa7
   +0x038 HighWaterNumberOfHandles : 0x6ff
   +0x040 TypeInfo         : _OBJECT_TYPE_INITIALIZER
   +0x0b8 TypeLock         : _EX_PUSH_LOCK
   +0x0c0 Key              : 0x636f7250
   +0x0c8 CallbackList     : _LIST_ENTRY [ 0xffffd380`a25f5a30 - 0xffffd380`a234f8c0 ]
   +0x0d8 SeMandatoryLabelMask : 3
   +0x0dc SeTrustConstraintMask : 0
```

Two interesting members are _TypeInfo_ and _CallbackList_.

_TypeInfo_ contains pointers to functions that are called when certain 'procedures' are carried out on objects of this type.

```
[+0x030] DumpProcedure    : 0x0 : 0x0 [Type: void (__cdecl*)(void *,_OBJECT_DUMP_CONTROL *)]
[+0x038] OpenProcedure    : 0xfffff804b05cf350 : ntkrnlmp!PspProcessOpen+0x0 [Type: long (__cdecl*)(_OB_OPEN_REASON,char,_EPROCESS *,void *,unsigned long *,unsigned long)]
[+0x040] CloseProcedure   : 0xfffff804b0607f40 : ntkrnlmp!PspProcessClose+0x0 [Type: void (__cdecl*)(_EPROCESS *,void *,unsigned __int64,unsigned __int64)]
[+0x048] DeleteProcedure  : 0xfffff804b04a30b0 : ntkrnlmp!PspProcessDelete+0x0 [Type: void (__cdecl*)(void *)]
[+0x050] ParseProcedure   : 0x0 : 0x0 [Type: long (__cdecl*)(void *,void *,_ACCESS_STATE *,char,unsigned long,_UNICODE_STRING *,_UNICODE_STRING *,void *,_SECURITY_QUALITY_OF_SERVICE *,void * *)]
[+0x050] ParseProcedureEx : 0x0 : 0x0 [Type: long (__cdecl*)(void *,void *,_ACCESS_STATE *,char,unsigned long,_UNICODE_STRING *,_UNICODE_STRING *,void *,_SECURITY_QUALITY_OF_SERVICE *,_OB_EXTENDED_PARSE_PARAMETERS *,void * *)]
[+0x058] SecurityProcedure : 0xfffff804b04c9df0 : ntkrnlmp!SeDefaultObjectMethod+0x0 [Type: long (__cdecl*)(void *,_SECURITY_OPERATION_CODE,unsigned long *,void *,unsigned long *,void * *,_POOL_TYPE,_GENERIC_MAPPING *,char)]
[+0x060] QueryNameProcedure : 0x0 : 0x0 [Type: long (__cdecl*)(void *,unsigned char,_OBJECT_NAME_INFORMATION *,unsigned long,unsigned long *,char)]
[+0x068] OkayToCloseProcedure : 0x0 : 0x0 [Type: unsigned char (__cdecl*)(_EPROCESS *,void *,void *,char)]
```

WinDbg helpfully shows us that `PspProcessOpen` is the function responsible for the `OpenProcedure`, `PspProcessClose` for the `CloseProcedure`, and `PspProcessDelete` for the `DeleteProcedure`.  You'll also notice that not every type of procedure has an associated function, presumably because they're not relevant to the 'Process' object type.

_CallbackList_ is a doubly linked list of objects.  This is a type list where the each node contains pointers to both to the next and previous node.

![image](image removed)

[https://en.wikipedia.org/wiki/Doubly\_linked\_list](https://en.wikipedia.org/wiki/Doubly%5C_linked%5C_list)

The type of objects in this list are `CALLBACK_ENTRY_ITEM` structures, and these define the callbacks that have been registered for this object type.

```c
typedef struct _CALLBACK_ENTRY_ITEM {
    LIST_ENTRY EntryItemList;
    OB_OPERATION Operations;
    DWORD Active;
    CALLBACK_ENTRY * CallbackEntry;
    PVOID ObjectType;
    POB_PRE_OPERATION_CALLBACK PreOperation;
    POB_POST_OPERATION_CALLBACK PostOperation;
    QWORD unk;
} CALLBACK_ENTRY_ITEM, * PCALLBACK_ENTRY_ITEM;
```

The _Operations_ member describes the operation(s) on which the callback will be executed.  These are `0x1` for handle creation and `0x2` for handle duplication (or 0x3 for both).  The _Active_ member is basically an on/off switch for the callback.  `0x1` means the callback is enabled, and `0x0` means it's disabled.  The _PreOperation_ and _PostOperation_ members contain pointers to the actual pre and post operation callback functions.

The total size of this CALLBACK_ENTRY_ITEM structure is 64 bytes, so let's take a look at one of the entries:

```
lkd> dq 0xffffd380a234f8c0 (0xffffd380a234f8c0 + 0x40)
ffffd380`a234f8c0  ffffbf0f`e468b518 ffffd380`a25f5a30
ffffd380`a234f8d0  00000001`00000003 ffffd380`a234f8a0
ffffd380`a234f8e0  ffffbf0f`e468b450 fffff804`42faf2b0
ffffd380`a234f8f0  00000000`00000000 00000000`00000000
ffffd380`a234f900  ffffbf0f`e477dd88
```

From this output, we can see that _Operations_ is set to **3**; _Active_ to **1**, the _PreOperation_ callback function is at **fffff804`42faf2b0** and the _PostOperation_ callback is **NULL**.  Furthermore, the _PreOperation_ callback function lives in the WdFilter module.

```
lkd> lm a fffff804`42faf2b0
Browse full module list
start             end                 module name
fffff804`42f80000 fffff804`4301b000   WdFilter   (deferred)
```

The way to disable one of these callbacks is just to set the _Active_ member to 0x0.

```
lkd> eb (0xffffd380a234f8c0 + 0x14) 0
lkd> dq 0xffffd380a234f8c0 (0xffffd380a234f8c0 + 0x40)
ffffd380`a234f8c0  ffffbf0f`e468b518 ffffd380`a25f5a30
ffffd380`a234f8d0  00000000`00000003 ffffd380`a234f8a0
ffffd380`a234f8e0  ffffbf0f`e468b450 fffff804`42faf2b0
ffffd380`a234f8f0  00000000`00000000 00000000`00000000
ffffd380`a234f900  ffffbf0f`e477dd88
```

## CmRegisterCallbackEx

[CmRegisterCallbackEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-cmregistercallbackex) can be used to register callback routines to monitor, block, or modify registry operations.

```c
NTSTATUS
ExCallbackFunction(
	_In_     PVOID CallbackContext,
	_In_opt_ PVOID Argument1,
	_In_opt_ PVOID Argument2
)
{
	...
}
```

_Argument1_ is a `REG_NOTIFY_CLASS` enum that specifies the type of registry operation being performed.  These include:

- `RegNtPreCreateKeyEx` - a thread is attempting to create a key.
- `RegNtPreSaveKey` - a thread is attempting to save a key's information.
- `RegNtPreQueryKeySecurity` - a thread is attempting to obtain a key's security information.
- `RegNtPreSetKeySecurity` - a thread is attempting to set a key's security information.

_Argument2_ is a pointer to a structure that contains information specific to the type of registry operation being carried out.  For example, if _Argument1_ was RegNtPreCreateKeyEx, then _Argument2_ would be a pointer to a `REG_CREATE_KEY_INFORMATION_V1` structure.  This structure has many members but one of them is a pointer to a `UNICODE_STRING` that contains the path of the new registry key.

If the driver wishes to block the creation of the key, it can simply return a non-success NTSTATUS value, as with processes.  This can be used to block the creation of keys known to to be abused for privilege escalation, UAC bypasses, and do on.

These callbacks are stored in a table called CallbackListHead.

```
lkd> dq nt!CallbackListHead
fffff806`92cf7290  ffff8f88`086c8d50 ffff8f88`0bce8150
fffff806`92cf72a0  00000000`00000000 00000000`00000000
fffff806`92cf72b0  fffff806`92cf72b0 fffff806`92cf72b0
```

This is a linked list of `CMREG_CALLBACK` structures.

```c
typedef struct _CMREG_CALLBACK {
    LIST_ENTRY List;
    ULONG Unknown1;
    ULONG Unknown2;
    LARGE_INTEGER Cookie;
    PVOID Unknown3;
    PEX_CALLBACK_FUNCTION Function;
} CMREG_CALLBACK, *PCMREG_CALLBACK;
```

In the example output above:

- **ffff8f88`086c8d50** is a pointer to the previous entry.
- **ffff8f88`0bce8150** is a pointer to the next entry.
- **fffff806`92cf72b0** is the callback function.

You can see the next entry by doing `` dps ffff8f88`0bce8150 `` in WinDbg.  Here's an example of a registry callback for Defender.

```
lkd> dq ffff8f88`086c8d50
ffff8f88`086c8d50  ffff8f88`0bce3bf0 fffff806`92cf7290
ffff8f88`086c8d60  00000000`00000000 01dbfff1`719185b6
ffff8f88`086c8d70  00000000`00000000 fffff806`2526aec0

lkd> lm a fffff806`2526aec0
Browse full module list
start             end                 module name
fffff806`25240000 fffff806`252db000   WdFilter   (deferred)
```

Because there is no 'active' member in this structure like there is for CALLBACK_ENTRY_ITEM, the way we disable a registry callback is to manipulate the linked list pointers to effectively unlink the entry of interest.  If we look at this diagram again:

![image](image removed)

To remove the '99' node from the list, we'd update the '12' node to point to the '37' node and update the '37' node to point back to the '12' node.  Anything walking the list (from either direction) would therefore skip over the '99' node entirely.

![image](image removed)
