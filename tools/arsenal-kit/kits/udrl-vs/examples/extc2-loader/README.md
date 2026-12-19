**Attention:** We have removed the `ExternalC2Sleep()` functionality from 
Sleepmask-VS and included it in UDRL-VS as it is tightly coupled to the 
extc2-loader. Instructions on how to use `extc2-sleepmask.cpp` can be found 
under the Sleepmask-VS subheading below.

# ExtC2 Loader Example

This example demonstrates how to load Beacon and an External C2 DLL at the same
time from a single payload file. It utilizes Beacon User Data's `ALLOCATED_MEMORY` 
functionality to track the in-memory footprint of both DLLs and saves several 
event handles in its `custom` field. This makes it possible for the Sleepmask to 
synchronize the concurrent threads and mask the entire capability at runtime.

Please note, the `extc2-loader` is a PoC loader and should **only** be used in 
conjunction with External C2 payloads. It is also not compatible with the `inject`,
`spawn`, `spawnas`, `spawnu`, `elevate` commands as the parent Beacon will link 
 to the child before the External C2 DLL and cause it to fail. 

More information can be found in the following blog post.

https://cobaltstrike.com/blog/revisiting-the-udrl-part-3-beacon-user-data

## Quick Start Guide

To get started, use the instructions in the UDRL-VS project README as well as 
the information provided below.

**Note:** This loader creates a very large payload file. It is therefore 
important to increase the "stage size" when generating artifacts via the Arsenal 
kit.

### ExtC2-Loader

* The `extc2-loader` always requires the `Release` build of the extc2-dll project. 
  Therefore, it is important to compile the `Release` build before exporting a debug 
  Beacon.
* The `udrl-vs.cna` script creates a bind pipe listener called `extc2-pipe-listener`. 
  Use this when exporting any payloads.
* The `extc2-loader`/`extc2-dll` must have network visibility of the team server's 
  External C2 listener (`<team server IP>:2222`).

### ExtC2-Dll

In Debug mode, the extc2-dll compiles to an executable (`.exe`) which makes it 
possible to debug it independently of Cobalt Strike/Beacon.

To start debugging the External C2 component only (without Beacon):

* Start the teamserver with the `example.profile` in the project directory.
* Create an External C2 listener.
* Update `InitExternalC2()` in `Utils.cpp` to include the External C2 server's 
  IP/Port.
* Ensure that the extc2-dll has network visibility of the above mentioned External 
  C2 listener (`<team server IP>:2222`)
* Set `DEBUG_EXTERNAL_C2_ONLY` to 1 in `Debug.h`
* Start the Visual Studio Debugger
  * Make sure to right-click the project in the Solution Explorer and select 
    `Set As Startup Project`).

## Sleepmask-VS

The extc2-loader was designed to work in combination with Sleepmask-VS to ensure 
that both Beacon and the External C2 DLL can be masked at runtime.

To use these two features together:

* Clone the Sleepmask-VS repository (`C:\repos\sleepmask-vs`)
* Copy `.\examples\extc2-loader\extc2-sleepmask\extc2-sleepmask.cpp` from udrl-vs to
  the Sleepmask-VS project directory (i.e `C:\repos\sleepmask-vs\sleepmask-vs\extc2-sleepmask.cpp`)
* Open the Sleepmask-VS solution (`sleepmask-vs.sln`)
* Right click the `Source Files` folder -> Add -> Existing Item and select the copied 
  `extc2-sleepmask.cpp` file
* Compile the x86/x64 Release candidates
* Update `sleepmask.cna` to include `extc2-sleepmask` in its `%SLEEP_MASK_NAMES` hash map.
  For example:
  ```
    %SLEEP_MASK_NAMES = ohash(
        none => "Default (Built-in)",
        default-sleepmask => "Default (SLEEPMASK-VS)",
        indirectsyscalls-sleepmask => "Indirect Syscalls",
        retaddrspoofing-sleepmask => "Return Address Spoofing",
        draugr-sleepmask => "Draugr",
        extc2-sleepmask => "External C2" # <--- extc2-sleepmask entry
    );
  ```
* Load `sleepmask.cna` to Cobalt Strike (via the Script Manager)
* Open Sleepmask -> Preferences
* Select `External C2` in the Sleepmasks drop down menu item.
* Save the Config
* Open UDRL-VS -> Preferences (assuming `udrl-vs.cna` is already loaded in Cobalt Strike)
* Select `External C2` in the Beacon loader drop down menu item.
* Save the Config
* Export an External C2 payload using the `extc2-pipe-listener`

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


