# Disclaimer

> [!INFO] Info
> This course is written by Zero-Point Security, and they provide excellent materials. If you enjoy their course, please support them and take courses and certification with them, as their certifications are among the most valuable on the market. You will also benefit from more recent versions.

I decided to share this course for free, because there are a lot of people who would resell it, with no added value. Please, do not ask for PDF, PDF file format is not the main format offered by them. Finally, there is no need to always chase the "latest" version of the course, few months or years old is OK and should not be an excuse to not start learning; fundamentals of each topic (AD pentest, web pentest, SoC, Threat Hunting...) don't and won't change. If you want latest and most up to date content, you must find blogs, follow the news, read specialized websites.

Just a heads up on updates: If you're wondering if I have the latest updated version of this course, "bro do you have updated course?!!!", the answer is no. Sourcing these means dealing with other people's accounts, so grabbing constant updates just isn't feasible. Plus, you aren't missing much. Honestly, 95% of the core material in these courses stays exactly the same anyway.

Don't fall into the trap of wasting time looking for the "absolute last latest" files when you could just start studying now. Master the fundamentals with this, and once you're autonomous, you can catch up on the newest stuff through specialized blogs and research articles.

Enjoy, and never stop learning,

Tamarisk / @OffsecExam https://linktr.ee/offsecexam

# EDR Telemetry

The purpose of this chapter is to provide an overview of the typical telemetry sources that EDRs use to fuel their detection and response logic.  Once we understand how these products disrupt our tradecraft, we can work on circumventing them.  Before we get too far in, I want to cover a little bit of history and background knowledge.

## APIs

The majority of implants and malware that run on an endpoint rely heavily on the native Windows API to carry out certain objectives.  The following is a non-exhaustive list of APIs that Beacon uses - everything from token tactics, process injection, and other post-ex actions require:

- CreateThread
- CreateRemoteThread
- GetThreadContext
- SetThreadContext
- OpenProcess
- OpenThread
- VirtualAlloc
- VirtualAllocEx
- WriteProcessMemory
- ReadProcessMemory
- VirtualProtect
- VirtualProtectEx
- VirtualQuery
- VirtualFree

These functions are exported from Windows DLLs, such as KernelBase.dll.  The DLLs are either loaded into a process by default, or loaded at runtime using an API like LoadLibrary.

Code loaded from DLLs, including KernelBase.dll and ntdll.dll, exist in "user mode".  Each application running in user mode receives its own region of private virtual memory allocated by the operating system.  If an application in user mode crashes, other applications are not affected and its resources are simply released.

Conversely, all code running in "kernel mode" share the same virtual address space.  If a kernel mode driver does something wrong, it can crash the entire computer.  Only code running in the kernel can interact with a computer's physical hardware, such as its RAM and hard drives.

![image](image removed)

https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/images/userandkernelmode01.png

Static analysis of a user mode API, such as OpenProcess (exported from KernelBase.dll), shows that it calls NtOpenProcess, which is exported from ntdll.dll.  It moves the ProcessHandle receives from NtOpenProcess into the RAX CPU register so that it can be returned to the caller of OpenProcess.

![image](image removed)

In the x64 calling convention, scalar values are returned through RAX and non-scalar types (such as floats, doubles, and vectors) are returned through XMM0.

NtOpenProcess in ntdll.dll performs a syscall instruction, which allows code execution to pass from user mode into kernel mode.

![image](image removed)

The Windows kernel, ntoskrnl.exe, is where the real functionality of "open process" is implemented.  All of the relevant access checks and creation of the handle happens here, before returning back to the caller in user mode.

There is some nuance excluded for brevity but this flow essentially looks something like this:

![image](image removed)

## System Service Descriptor Table

The System Service Descriptor Table (SSDT) can be thought of as a lookup table to map syscall numbers to corresponding function pointers in the kernel.  In the screenshot above, NtOpenProcess executes `mov eax, 0x26`, which moves the decimal value 38 into the EAX register.  This is the syscall number for NtOpenProcess; and every syscall has its [own number](https://github.com/j00ru/windows-syscalls).  When the syscall instruction is made, the kernel uses the value in EAX to lookup the relevant entry in the SSDT and jumps to the correct routine.

Prior to Windows Vista, security vendors were able to monitor API usage by hooking entries in the SSDT.  Instead of execution jumping to the correct routine, it would jump somewhere else, like a routine in the vendor's own driver.  This allowed the driver to monitor, modify or block execution as desired.

Microsoft put a stop to this by introducing Kernel Patch Protection (KPP), also known as PatchGuard.  This works by periodically checking critical kernel structures, such as the SSDT, and triggering a "bug check", aka BSOD, if any changes are detected.  This was a non-trivial change in the Windows ecosystem and ejecting security vendors from the kernel did cause some blowback.  Symantec even tried to sue Microsoft over it.

## User mode vs Kernel mode

Since vendors can no longer hook in kernel mode, they moved to user mode hooking.  However, there's still a desire and push by vendors to get more access to the kernel because it's simply superior from a detection and response perspective.  Microsoft do not want 3rd party drivers in the kernel, for reasons demonstrated by the CrowdStrike [incident](https://blogs.microsoft.com/blog/2024/07/20/helping-our-customers-through-the-crowdstrike-outage/).

Although they do currently allow vendors to run kernel drivers, and even introduced callback objects and ETW-TI telemetry to help improve their visibility into kernel events, Microsoft are [planning](https://blogs.windows.com/windowsexperience/2025/06/26/the-windows-resiliency-initiative-building-resilience-for-a-future-ready-enterprise/) more changes in Windows 11 that will allow (force?) vendors to run their solutions outside of the kernel.  Their goal is obviously to provide vendors with the telemetry and access required to function "properly", without compromising on system stability.

These changes, whatever they end up being, have the potential to fundamentally change how AV and EDR products operate in the future.  If Microsoft are legally able to force vendors out of the kernel, then they themselves will have to change how their consumer Defender and enterprise Defender for Endpoint products work.  Many courts across the world, including the US, would likely consider it a breach of anti-competition laws if Microsoft could run kernel mode drivers for Defender while disallowing 3rd party vendors from doing the same.  Either everyone is in the kernel, or nobody is.

As security professionals, red or blue, this is an evolving landscape that we just have to keep our eye on and respond accordingly.
