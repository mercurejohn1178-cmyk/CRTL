# Disclaimer

> [!INFO] Info
> This course is written by Zero-Point Security, and they provide excellent materials. If you enjoy their course, please support them and take courses and certification with them, as their certifications are among the most valuable on the market. You will also benefit from more recent versions.

I decided to share this course for free, because there are a lot of people who would resell it, with no added value. Please, do not ask for PDF, PDF file format is not the main format offered by them. Finally, there is no need to always chase the "latest" version of the course, few months or years old is OK and should not be an excuse to not start learning; fundamentals of each topic (AD pentest, web pentest, SoC, Threat Hunting...) don't and won't change. If you want latest and most up to date content, you must find blogs, follow the news, read specialized websites.

Just a heads up on updates: If you're wondering if I have the latest updated version of this course, "bro do you have updated course?!!!", the answer is no. Sourcing these means dealing with other people's accounts, so grabbing constant updates just isn't feasible. Plus, you aren't missing much. Honestly, 95% of the core material in these courses stays exactly the same anyway.

Don't fall into the trap of wasting time looking for the "absolute last latest" files when you could just start studying now. Master the fundamentals with this, and once you're autonomous, you can catch up on the newest stuff through specialized blogs and research articles.

Enjoy, and never stop learning,

Tamarisk / @OffsecExam https://linktr.ee/offsecexam

# App Control for Business

App Control for Business is, funnily enough, an application control technology built into Windows.  Its purpose is to restrict the applications, scripts, and drivers that can be run on a computer by way of a software restriction policy.  App Control is similar in principal to AppLocker, but with a key difference - where AppLocker is enforced by a user mode service (AppIDSvc), App Control is enforced by the kernel.  This makes it more robust and more difficult to bypass.  Furthermore, AppLocker is only considered to be a defence-in-depth feature but Microsoft recognizes App Control as an official [security boundary](https://www.microsoft.com/en-us/msrc/windows-security-servicing-criteria).  As such, many bypasses end up being patched.

App Control rules can be based on:

- The path where the app exists on disk.
- Attributes of the app's binary, such as OriginalFilename, Version, or file hash.
- The reputation of the app as determined by Microsoft's [Intelligent Security Graph](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/use-appcontrol-with-intelligent-security-graph) (ISG).
- The code signing certificate used to sign the app.

## App Control policies

Raw policy files are defined in XML format and can be produced using tools such as the `New-CIPolicy` PowerShell cmdlet, or the App Control for Business Wizard.  It's common practice to create a single base policy, with multiple supplemental policies.  The base policy will typically allow core Windows components, perhaps store apps, Office 365, and signed WHQL kernel drivers.  Supplemental policies can then be added for additional 3rd party and internal LOB (Line of Business) applications as needed.

It used to be a requirement to merge all of these into a single policy for deployment, but since Windows 10 1903 and Server 2022,  admins can deploy multiple policies side-by-side.  This includes deploying both enforced and audit policies at the same time.

The raw XML files are built to Code Integrity Policy (*.cip) files for deployment, which is a proprietary binary format, and these are then copied to `C:\Windows\System32\CodeIntegrity\CIPolicies\Active` on target systems for them to take effect.

## WDACTools

Matt Graeber wrote the [WDACTools](https://github.com/mattifestation/WDACTools) PowerShell module, which is designed to build, configure, deploy, and audit Windows Defender Application Control (WDAC) policies.  This tool works on App Control policies, although the schema is not 100% up to date.

Because App Control also places PowerShell in constrained language mode, the most viable way to analyse the CIP files are to copy them offline if you can.  The `ConvertTo-WDACCodeIntegrityPolicy` cmdlet will take a binary CIP file and reverses it back to the original XML format.

```
PS C:\Users\Attacker\Desktop\CIPs> ipmo C:\Tools\WDACTools\WDACTools.psd1
PS C:\Users\Attacker\Desktop\CIPs> ConvertTo-WDACCodeIntegrityPolicy -BinaryFilePath '.\{e01193e3-74ca-4f99-83d7-1a9522374b3f}.CIP' -XmlFilePath '.\{e01193e3-74ca-4f99-83d7-1a9522374b3f}.xml'
```

One of the first entries in the policy file are the _PoilcyID_ and _BasePolicyID_.

```xml
<PolicyID>{E01193E3-74CA-4F99-83D7-1A9522374B3F}</PolicyID>
<BasePolicyID>{E01193E3-74CA-4F99-83D7-1A9522374B3F}</BasePolicyID>
```

If both values are the same, then you're looking at a base policy.  If they are different, then you're looking at a supplemental policy.

## Rule options

Next are the rule options that are enabled in the policy.

```xml
<Rules>
  <Rule>
    <Option>Enabled:UMCI</Option>
  </Rule>
  ...
</Rules>
```

Some key options include:

- Audit Mode
    This only logs information about binaries and scripts that would have been blocked if the policy was enforced.
- UMCI
    User-Mode Code Integrity (UMCI) restricts both kernel-mode and user-mode binaries.  If this is disabled, then only kernel-mode binaries (e.g. drivers) are restricted.
- Unsigned System Integrity Policy
    This allows the policy files to remain unsigned and is enabled by default.  When disabled, the policy files must be signed by a trusted CA.
- Update Policy No Reboot
    This allows future policy updates to apply without requiring a system reboot.
- Runtime FilePath Rule Protection
    This is enabled by default, but if disabled, it prevents the runtime check that allows FilePath rules for paths that are only writable by an administrator.
- Dynamic Code Security
    This is disabled by default, but if enabled it enforces the policy for .NET applications and dynamically loaded libraries (i.e. code that is dynamically loaded or compiled at runtime).

## Default signers and EKUs

The base policy will broadly define the publishers that the admins want to allow, which are typically the default Windows certificates.  Unfortunately, this isn't very easy to confirm because the reversed XML doesn't preserve the signer names from the original.

For example, the original policy may contain this:

```xml
<Signer Name="MincryptKnownRootMicrosoftProductRoot1997" ID="ID_SIGNER_MICROSOFT_PRODUCT_1997">
  <CertRoot Type="Wellknown" Value="04" />
</Signer>
```

But the reverse poilcy displays them like this:

```xml
<Signer Name="Signer 1" ID="ID_SIGNER_S_0001">
  <CertRoot Type="Wellknown" Value="04" />
</Signer>
```

The EKUs do retain their friendly name, such as:

```xml
<EKUs>
  <EKU ID="ID_EKU_E_0001" Value="010A2B0601040182374C0301" FriendlyName="Windows Store" />
</EKUs>
```

It would therefore be reasonable to work on the assumption that this base policy allows all Microsoft signed binaries, and those from the Windows Store.

## Supplemental policies

Supplemental policies are used to extend a base policy with additional allow rules.  For example, if admins wanted to allow a 3rd party application, they would likely create a supplemental policy to allow that specific publisher or file path.

The following is an example of allowing _7zFM.exe_ from the Program Files directory.

```xml
<PolicyID>{C3C533E1-8D36-41E5-BD04-7E096BCE1C8D}</PolicyID>
<BasePolicyID>{E01193E3-74CA-4F99-83D7-1A9522374B3F}</BasePolicyID>
...
<FileRules>
  <Allow ID="ID_ALLOW_PATH_0" FriendlyName="7-Zip" FilePath="%OSDRIVE%\Program Files\7-Zip\7zFM.exe"/>
</FileRules>
...
```

## Deny rules

Supplemental policies are designed to expand what the base policy trusts, and as such, only support allow rules.  If admins want to create specific deny rules, then they must be defined in a base policy.

Denying based on files rules could look something like this:

```xml
<FileRules>
  <Deny ID="ID_DENY_D_0001" FilePath="%WINDIR%\regedit.exe"/>
  <FileAttrib ID="ID_FILEATTRIB_F_0002" FileName="RefreshPolicy.exe" MinimumFileVersion="10.0.19042.0"/>
</FileRules>
```

Deny rules always take priority over allow rules, so even though the base policy allows any Microsoft-signed application to run, this deny rule will specifically prevent regedit from running.
