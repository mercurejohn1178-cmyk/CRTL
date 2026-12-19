# User-Defined Reflective Loader Visual Studio (UDRL-VS)

This kit contains the User-Defined Reflective Loader Visual Studio (UDRL-VS) template. 
UDRL-VS is a library of functions to help support the development of reflective loaders. 
It is accompanied by three blog posts to explain the rationale behind it and introduce 
some key concepts. The posts can be found here:

* https://cobaltstrike.com/blog/revisiting-the-udrl-part-1-simplifying-development
* https://cobaltstrike.com/blog/revisiting-the-udrl-part-2-obfuscation-masking
* https://cobaltstrike.com/blog/revisiting-the-udrl-part-3-beacon-user-data

The UDRL-VS kit is primarily intended to function as a library. However, the
`udrl-vs/examples` directory contains example loaders to demonstrate different
techniques. These examples have been briefly described below, and more information 
on how to use/Debug them can be found in the README files - `/examples/<loader>/README.md`.

* `bud-loader` - a "Double Pulsar" style loader that shows how to pass information 
   from a UDRL to Beacon.
* `default-loader` - a "Double Pulsar" style loader based upon Stephen Fewer's original 
   reflective loader example.
* `extc2-loader` - a "Double Pulsar" style loader that builds upon the `bud-loader` to 
   demonstrate memory tracking and how to pass information from a UDRL to the Sleepmask.
* `obfuscation-loader` - a "Double Pulsar" style loader that uses a custom approach to 
   obfuscation and masking.
* `postex-loader` - a "Double Pulsar" style loader for Post Exploitation DLLs.

## Prerequisites:

Required:

* An x64 Windows 10/11 development machine (without a security solution)
* Visual Studio Community/Pro/Enterprise 2022 (Desktop Development with C++ installed).
* Python3 (x64 v3.9+) - complete with the Python Launcher for Windows (`py.exe`).
* Python dependencies (`py.exe -m pip install -r requirements.txt`).
* A licensed teamserver.

**Note:** The UDRL-VS loaders have been tested with Visual Studio Community 2022/2026
and the Windows 10 SDK `10.0.26100.0`.

Optional:

* Python3 (x86) - required to test x86 payloads (requires `pefile`).

**Note:** The Visual Studio project expects to use `py.exe`, which is the Python Launcher for 
Windows - https://docs.python.org/3/using/windows.html#launcher. This is installed by default 
by the Windows Python installer but the build will fail if this is not set up.

## Quick Start

To get started use the instructions found below:

### Release Build

To use the Release build:
* Open the UDRL-VS solution in Visual Studio and compile the `Release` builds for both x86/64.
* Start the teamserver with the `example.profile` in the project directory.
* Load `./udrl-vs.cna` to Cobalt Strike. This will create a new menu item called `UDRL-VS`.
* Open UDRL-VS -> Preferences
* Select a Beacon/Postex loader from the drop down menu items.
* Save the config.
* [Optional] Test the `Release` build (the below example is for x64):
  * Open UDRL-VS -> Preferences
  * Export a Debug Beacon to the udrl-vs directory (this will export a debug Beacon for the currently selected Beacon loader).
  * Test the loader:
    * `py.exe .\udrl.py prepend-udrl <path\to\beacon_x64.bin> <path\to\loader.x64.exe>`
* Export a Beacon payload.
  * Modify `stage size` if using Cobalt Strike's default shellcode runners/the artifact kit.

**Note:** Make sure to use the 32-bit version of Python when testing the x86 builds!

### Debug Build

To start debugging
* Open the UDRL-VS solution in Visual Studio
* Start the teamserver with the `example.profile` in the project directory.
* Load `./udrl-vs.cna` to Cobalt Strike. This will create a new menu item called `UDRL-VS`.
* Open UDRL-VS -> Preferences
* Select a Beacon loader from the drop down menu items.
* Export a Debug Beacon to the udrl-vs directory (this will export a debug Beacon for the currently selected Beacon loader).
* Add the DLL to the project (the below example is for x64):
  * `py.exe .\udrl.py xxd <path\to\beacon_x64.bin> .\library\DebugDLL.x64.h`.
* Right-click the loader project in the Solution Explorer and select `Set As Startup Project`).
* Start the Visual Studio Debugger

## Creating A Loader

To start from the beginning, and create a new loader:

* Open the udrl-vs.sln solution.
* Create a new project (File->New->Project).
  * Select C++ Console App.
  * Give the loader a name and under "Solution" make sure to select "Add to Solution".
* Add a reference to the UDRL-VS library.
  * Right click the new project->Add->Reference and check "library".
* Apply the provided properties file (`loader.prop`).
  * Open Visual Studio's Property Manager (the location can vary, use the search bar "Property Manager")
  * Right click the new project->Add Existing Property Sheet.
  * Add `loader.prop` to apply the required project settings.
* Add a Debug DLL to the project - `py.exe .\udrl.py xxd <path\to\beacon_x64.bin> .\library\DebugDLL.x64.h`
* Create a `ReflectiveLoader.cpp` source file and a `ReflectiveLoader.h` header.
* Begin Development.

## Additional Considerations

As part of the quick start guide, we provided `example.profile` to get you up
and running. This is a simple profile based upon a public example to simplify
the workflow.

Please be aware of the following when developing custom UDRLs:

* Only the communication elements of a given C2 profile (HTTP/HTTPs/DNS etc) are
applied to a Beacon exported via one of the `BEACON_RDLL_GENERATE*` hooks. PE 
modifications should be applied to Beacon using Aggressor as shown in the 
obfuscation-loader example.
* The teamserver needs to be able to parse Beacon in order to apply transformations.
Modify header values like `MZ`, `PE` and `e_lfanew` last after performing all 
other modifications.
* The `prepend` style loader will increase the size of Beacon. Be sure to account
for this when generating artifacts via the Arsenal kit.
* Developing PIC code can be challenging and difficult to Debug. For example, we experienced
crashes on x86 builds when upgrading from Visual Studio 17.9.x to 17.10.x due to optimization.
We wanted to highlight this issue as it may save you some time debugging.

## Sleep Mask

The Sleep Mask kit is an important aspect of Cobalt Strike's evasion strategy.
As a result, we have created Sleepmask-VS to accompany the UDRL-VS loaders. 
For more information see the README on our public Github:

https://github.com/Cobalt-Strike/sleepmask-vs

## The UDRL-VS Template

This template is based on the classic reflective
loader by Stephen Fewer https://github.com/stephenfewer/ReflectiveDLLInjection. 
Modifications have been made to simplify it and remove unused code. 
New code has also been added to help simplify development and debugging.

## References

- Reflective DLL Injection by Stephen Fewer: https://github.com/stephenfewer/ReflectiveDLLInjection
- BokuLoader by Bobby Cooke and Santiago Pecin: https://github.com/boku7/BokuLoader
- AceLdr by Kyle Avery: https://github.com/kyleavery/AceLdr
- TitanLdr by Austin Hudson: https://github.com/realoriginal/titanldr-ng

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
