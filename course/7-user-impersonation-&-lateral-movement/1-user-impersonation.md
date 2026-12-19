# User Impersonation

RTO covered multiple user impersonation techniques, but not all of them are viable in a modern EDR world.

## make_token / createnetonly

Beacon's `make_token` command leverages [LogonUserA](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-logonusera) to obtain a handle to a token that represents the target user.  It passes LOGON32_LOGON_NEW_CREDENTIALS as the logon type, which allows the caller to clone its current token and specify new credentials for outbound connections.  Rubeus' `createnetonly` command does something similar, but uses LOGON_NETCREDENTIALS_ONLY with [CreateProcessWithLogonW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createprocesswithlogonw) instead.

Both generate logon events where the process that performed the logon is recorded.  Using the make_token command when Beacon is running in an abnormal process, e.g. outside of System32 or Program Files, may trigger an EDR to alert on the event.  Since Rubeus demands a `/process` argument to specify which process to spawn, this is easier to control versus spawning a whole new Beacon in a different process.

It's likely that any 'installed' application path will be sufficient, but if you really want to blend in, consider using a process like _runas.exe_, as this creates these logon events by design.

## steal_token

There's often no problem with stealing and impersonating the primary access token of other processes, as long as we can call the underlying APIs (OpenProcess, OpenProcessToken, DuplicateToken, ImpersonateLoggedOnUser) in an OPSEC-safe way.  That may involve call stack spoofing, API unhooking, or syscalls, depending on the EDR you're up against.

## Kerberos

Most techniques like asktgt, asktgs, and s4u abuse (where raw Kerberos traffic is generated directly by the tool) are not possible against EDRs that monitor network traffic.  On Windows, the only native process that normally generates Kerberos traffic from a domain joined host is _lsass.exe_, although there are some exceptions like _AzureADConnect.exe_.

Dumping tickets and passing them into another logon session still works fine, as these actions don't touch LSASS directly, nor generate Kerberos traffic.  However, there are other heavy restrictions on Kerberos tradecraft on modern hosts, which are discussed in the Credential Guard chapter.
