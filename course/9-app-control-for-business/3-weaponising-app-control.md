# Weaponising App Control

Attackers who obtain local admin access to protected endpoints may be able to modify the deployed App Control policy.  They can add policies to whitelist their own tools and scripts, or even prevent AV and EDR solutions from running.

We can create (or modify) policies using the official tools like the [ConfigCI](https://learn.microsoft.com/en-us/powershell/module/configci/) PowerShell module, the [App Control Wizard](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/appcontrol-wizard) (my preferred option); or 3rd party tools like [WDACTools](https://github.com/mattifestation/WDACTools).

## Supplemental policies

As previously mentioned, supplemental policies can only be used to extend what a base policy trusts.  You cannot add deny rules to a supplemental policy - only allow rules.  However, these can be used to add allow rules for our own payloads, tools, scripts, etc.

From the App Control Wizard, select **Policy Creator**.

![image](image removed)

Then select **Multiple Policy Format** & **Supplemental Policy**.  Under the supplemental policy options, we need to provide the GUID of the base policy to extend.  You can get this from the reversed CIP files.

![image](image removed)

Click **Next** until you reach the **File Rules** section, and then **+ Add Custom** to build a rule.  You can define your rule however you want, although I would recommend against trying to whitelist huge portions of the computer, like *C:\**.  Try to be as targeted to your own tools as possible.

![image](image removed)

After defining your rule(s), allow the wizard to create your policy, and it will save both a raw XML file and the compiled CIP file.  This CIP file needs to be copied across to a target computer for deployment.

[CiTool](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/citool-commands) is a utility for managing app control policies.  It's installed by default on Windows 11 22H2+ and Windows Server 2025.  Simply run it with the `--update-policy` (or `-up`) option to apply your custom policy.  If _Update Policy No Reboot_ is enabled in the base policy, then this new supplemental policy will active immediately.

```
C:\Users\rsteel\Downloads>CiTool -up "{59481154-4FF1-48C3-99C4-248ED538E93E}.cip"
Operation Successful
Press Enter to Continue
```

To remove a policy afterwards, use `--remove-policy` (`-rp`).

## Deny-only base policies

Since you cannot have deny rules in a supplemental policy, they must be added to a base policy instead.  You could modify and overwrite an existing base policy, but since App Control allows for multiple base policies to exist side-by-side, it's easier to just deploy a custom deny-only base policy.

The App Control wizard cannot create a deny-only policy directly, so we need to start from an existing XML template - the "AllowAll" template located in `C:\Windows\schemas\CodeIntegrity\ExamplePolicies` is perfect for this.

It seems counterintuitive to start from an "allow all" template, but failing to do so may result in the entire computer being bricked.  This is because some code is _explicitly_ denied and all other code is _implicitly_ denied if there are no rules to authorize it.  We therefore need this policy to allow everything _except_ for the things we want to specifically deny.  This policy also won't suddenly allow everything to run because when multiple base policies are deployed, an application must be permitted to run by every base policy, not just one of them.

With that in mind, open the App Control wizard and select **Policy Editor**.

![image](image removed)

Open the AllowAll.xml template to edit, but define the new save location to somewhere else (e.g. your desktop).

![image](image removed)

As you click through to the file rules, you'll see the two allow rules (one for user mode and one for kernel mode).  You can now add your custom rule, making sure to set the action to **Deny**.  For example, to prevent the WinDefend service from running, we can deny the path `C:\Program Files\Windows Defender\MsMpEng.exe`.

![image](image removed)

Since MsMpEng.exe will already running, a system restart is required before the policy can apply.  When the system starts up again, the process will be blocked.

![image](image removed)
