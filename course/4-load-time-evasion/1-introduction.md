# Disclaimer

> [!INFO] Info
> This course is written by Zero-Point Security, and they provide excellent materials. If you enjoy their course, please support them and take courses and certification with them, as their certifications are among the most valuable on the market. You will also benefit from more recent versions.

I decided to share this course for free, because there are a lot of people who would resell it, with no added value. Please, do not ask for PDF, PDF file format is not the main format offered by them. Finally, there is no need to always chase the "latest" version of the course, few months or years old is OK and should not be an excuse to not start learning; fundamentals of each topic (AD pentest, web pentest, SoC, Threat Hunting...) don't and won't change. If you want latest and most up to date content, you must find blogs, follow the news, read specialized websites.

Just a heads up on updates: If you're wondering if I have the latest updated version of this course, "bro do you have updated course?!!!", the answer is no. Sourcing these means dealing with other people's accounts, so grabbing constant updates just isn't feasible. Plus, you aren't missing much. Honestly, 95% of the core material in these courses stays exactly the same anyway.

Don't fall into the trap of wasting time looking for the "absolute last latest" files when you could just start studying now. Master the fundamentals with this, and once you're autonomous, you can catch up on the newest stuff through specialized blogs and research articles.

Enjoy, and never stop learning,

Tamarisk / @OffsecExam https://linktr.ee/offsecexam

# Load-Time Evasion

As we know, Beacon is a Windows DLL that needs to be loaded into memory for it to run.  Traditionally, it has been implemented as a reflective DLL based on Stephen Fewer's [ReflectiveDLLInjection](https://github.com/stephenfewer/ReflectiveDLLInjection) project.  This is a type of DLL that exports a function that when executed, walks back over its own image, loads a fresh copy of itself into memory, resolves needed imports, performs relocations, etc, and then calls its entry point.

Malleable C2 provides some options for changing Beacon's reflective loading process, such as `stage.allocator`, `stage.magic_pe`, `stage.module_[x86/x64]`, `stage.obfuscate`, and more.  However, the User-Defined Reflective Loader (UDRL) was added in CS 4.4 to give operators complete control over Beacon's reflective loading process.  Because the reflective loader functionality was part of the Beacon DLL itself, the .text section of a custom loader was stomped into Beacon when a payload was generated.  This led to it being known as a 'stomped' loader.

CS 4.9 saw the introduction of a new type of loader modelled after the sRDI (Shellcode Reflective DLL Injection) / Double Pulsar technique.  This loader is prepended in front of the DLL, rather then being stomped into it, so is aptly known as a 'prepended' loader.

The following diagram illustrates the differences between the two.

![image](image removed)

https://www.cobaltstrike.com/blog/revisiting-the-udrl-part-1-simplifying-development

A prepended loader is objectively superior to a stomped loader, as it doesn't require an exported function, nor a shellcode stub over the DLLs DOS header, and provides far more obfuscation options.  The prepended loader became the default in CS 4.11 and the old stomped loader will be phased out in a future release.

For these reasons, we'll only focus on prepended loaders in this course.

There are definitely challenges when writing prepended loaders because they're implemented as position-independent code (PIC).  That is to say, they should be capable of being loaded anywhere into memory, executed, and "just work".  This was typically achieved in the past by writing assembly instructions by hand, but that isn't very accessible to most people and is prone to error.

It has therefore become more common to write and compile code in C, and then extract the .text section from the PE, as this is where the executable code lives.  But this also comes with a bunch of issues.  Since you're ditching all the other PE sections, the code cannot reference anything that may have been in .data, .rdata, .bss, etc - such as string constants and global variables.  There's also no access to native Windows APIs or C runtime functions.

Fortunately, this has paved the way for very clever people to release 'PIC frameworks', which provide developer-friendly features to ease PIC development and abstract many of these limitations away.

## UDRL-VS

The Cobalt Strike team provide a Visual Studio solution called **udrl-vs**, which is part of the Arsenal Kit download for licensed users.  This solution contains multiple reflective loader examples that can be used as they are, or customized, for use in Cobalt Strike.

Each project has been created as a console application, which makes them easy to run and debug with the Visual Studio debugger.  The final output from these projects are the extracted .text section of the executables.  The templates also provide handy macros, like `PIC_STRING`, which provide a way for developers to use strings in PIC-compatible way.

## Stardust

[Stardust](https://github.com/Cracked5pider/Stardust) is a C++ template designed to write entire implants as PIC (not as DLLs like Beacon is), but can be used to write any position-independent code.  This course does not use Stardust, but it is a favourite of [Alex Reid](https://x.com/Octoberfest73) who authored the [[/course/bof-dev]] course.

## Crystal Palace

[Crystal Palace](https://tradecraftgarden.org/crystalpalace.html) is an open source project maintained by [Raphael Mudge](https://aff-wg.org/about/) (the original creator of Cobalt Strike), and its goal is to ease the development of PIC capabilities and loaders.  It provides ergonomics for appending multiple resources to a loader, using strings, accessing Windows API, link-time optimizations, code mutations, and more.

It has become my favourite way of bringing custom evasion capabilities to Beacon, so this course will solely rely on [Crystal Kit](https://github.com/rasta-mouse/Crystal-Kit), which is my evasion kit for Cobalt Strike.
