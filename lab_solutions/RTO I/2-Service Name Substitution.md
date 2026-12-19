!INSTRUCTIONS[](https://raw.githubusercontent.com/ZeroPointSecurity/LabContent/refs/heads/main/header.md)

# Introduction

Hello @lab.User.FirstName @lab.User.LastName.

The objective of this lab is to abuse constrained delegation using an alternate service name.

Log into @lab.VirtualMachine(attacker-desktop).SelectLink with the password +++@lab.VirtualMachine(attacker-desktop).Password+++.

<br />

> [!NOTE]
> @lab.Activity(beacon)

===

## Enumeration

1. [ ] Launch Cobalt Strike and connect to the team server.
2. [ ] Confirm the presence of constrained delegation.
3. [ ] Impersonate the *rsteel* user.
4. [ ] Move laterally to the target machine.

	> [!HELP] You should know how to carry out these steps from previous labs.
  
===

## Exploitation

1. [ ] Dump the TGT for the target machine.
1. [ ] Perform the S4U abuse to obtain a usable service ticket for *time/lon-dc-1*, substituting the service name for *cifs*.
  
    ```Beacon-nocolor
    krb_s4u /ticket:[TGT] /service:time/lon-fs-1 /altservice:cifs /impersonateuser:Administrator
    ```

1. [ ] Leverage the ticket to access the C$ share on *lon-fs-1*.

<br />

> [!KNOWLEDGE] In this lab, you have learned how to combine constrained delegation and service name substitution to obtain service tickets useful for remote access.