# Disclaimer

> [!INFO] Info
> This course is written by Zero-Point Security, and they provide excellent materials. If you enjoy their course, please support them and take courses and certification with them, as their certifications are among the most valuable on the market. You will also benefit from more recent versions.

I decided to share this course for free, because there are a lot of people who would resell it, with no added value. Please, do not ask for PDF, PDF file format is not the main format offered by them. Finally, there is no need to always chase the "latest" version of the course, few months or years old is OK and should not be an excuse to not start learning; fundamentals of each topic (AD pentest, web pentest, SoC, Threat Hunting...) don't and won't change. If you want latest and most up to date content, you must find blogs, follow the news, read specialized websites.

Just a heads up on updates: If you're wondering if I have the latest updated version of this course, "bro do you have updated course?!!!", the answer is no. Sourcing these means dealing with other people's accounts, so grabbing constant updates just isn't feasible. Plus, you aren't missing much. Honestly, 95% of the core material in these courses stays exactly the same anyway.

Don't fall into the trap of wasting time looking for the "absolute last latest" files when you could just start studying now. Master the fundamentals with this, and once you're autonomous, you can catch up on the newest stuff through specialized blogs and research articles.

Enjoy, and never stop learning,

Tamarisk / @OffsecExam https://linktr.ee/offsecexam

# Runtime Evasion

The load-time evasion chapter was all about getting Beacon into memory without being detected via sensitive memory allocation and library load events.  This chapter is about keeping it there.  As we saw at the end of the previous lab, there are several ways that Beacon can be detected after it's been loaded into memory, namely:

- Unbacked API calls for the C2 channel.
- Static signatures that target the Beacon DLL.

Beacon's Sleepmask and BeaconGate features are the de-facto solution to these problems.  The Sleepmask is a memory-obfuscation feature that will obfuscate Beacon's memory when it goes to sleep between check-ins and job processing tasks.  BeaconGate is a feature that acts as an API proxy for Beacon.  It instructs Beacon to push supported API calls via the Sleepmask, where evasions like call stack spoofing can be implemented.

However, since we're not using the CS kits, we have to implement our evasion tradecraft via Crystal Palace PICs instead.  The way to do that is to load a PICO alongside the Beacon DLL, that will contain similar hooking and evasion tradecraft (such as call stack spoofing).

PICO is short for position-independent code object, and are Crystal Palace's convention for running COFFs in-memory.  They are like BOFs (Beacon Object Files), but without the Beacon-specific API.
