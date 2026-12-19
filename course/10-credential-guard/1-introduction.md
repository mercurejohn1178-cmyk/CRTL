# Disclaimer

> [!INFO] Info
> This course is written by Zero-Point Security, and they provide excellent materials. If you enjoy their course, please support them and take courses and certification with them, as their certifications are among the most valuable on the market. You will also benefit from more recent versions.

I decided to share this course for free, because there are a lot of people who would resell it, with no added value. Please, do not ask for PDF, PDF file format is not the main format offered by them. Finally, there is no need to always chase the "latest" version of the course, few months or years old is OK and should not be an excuse to not start learning; fundamentals of each topic (AD pentest, web pentest, SoC, Threat Hunting...) don't and won't change. If you want latest and most up to date content, you must find blogs, follow the news, read specialized websites.

Just a heads up on updates: If you're wondering if I have the latest updated version of this course, "bro do you have updated course?!!!", the answer is no. Sourcing these means dealing with other people's accounts, so grabbing constant updates just isn't feasible. Plus, you aren't missing much. Honestly, 95% of the core material in these courses stays exactly the same anyway.

Don't fall into the trap of wasting time looking for the "absolute last latest" files when you could just start studying now. Master the fundamentals with this, and once you're autonomous, you can catch up on the newest stuff through specialized blogs and research articles.

Enjoy, and never stop learning,

Tamarisk / @OffsecExam https://linktr.ee/offsecexam

# Credential Guard

Credential Guard uses hardware virtualisation and the Windows hypervisor to isolate secrets such as NTLM hashes, Kerberos Ticket Granting Tickets (TGTs) and other authentication materials, in a secure virtual container.  It prevents many credential access techniques including Mimikatz's sekurlsa::ekeys command for extracting Kerberos AES hashes; and Rubeus' dump command for extracting TGTs.

On systems where Credential Guard is not enabled, secrets are stored directly in the Local Security Authority (LSA) process - _lsass.exe_.  As we know, LSASS's memory is relatively open to being read or manipulated.  However, on systems where Credential Guard is enabled, secrets gets stored in a secure virtual enclave called the Isolated LSA - _LSAIso.exe_.

This Virtualisation-Based Security (VBS) enclave is an official security boundary as defined by Microsoft, and states that data inside the enclave cannot be accessed or tampered with from the outside.  This means that secrets stored by LSAIso are inaccessible to the rest of the operating system.

LSASS and LSAIso can communicate with either other via a number of remote procedure calls.

![image](image removed)

https://vinitpandey.com/2018/03/11/windows-defender-credential-guard-working-and-configuration/

Credential Guard should not be confused with LSA Protected Process (aka RunAsPPL) as detailed in the lesson on **Protected Processes**.

## Credential Guard secrets

When a user first logs in, they typically do so with a username and password (or sometimes a smart card).  The first thing LSA does is pass these initial credentials to LSAIso and asks it to store them.  LSAIso does so and returns a handle that LSA can be used to reference them later.  LSA can then destroy its copy of the initial credential material so they're no longer sitting around in user-mode memory.

Now the system needs to obtain a TGT for the user by sending an AS-REQ to the KDC.  If you recall your Kerberos theory, you'll know that (unless disabled on the account), the AS-REQ must include a timestamp that's encrypted with the user's secret.  But LSA no longer has a copy of the user's password, so what it must do instead is pass the plaintext data and the credential handle that it received earlier back to LSAIso, and ask it to perform the encryption.

And this is fundamentally how Credential Guard works - it acts as a broker to perform encryption and decryption routines, but the secrets themselves never leave the secure enclave.

LSAIso encrypts a timestamp with the credentials referenced by the provided handle, and gives the completed AS-REQ back to LSA.  LSA then sends it to the KDC and receives an AS-REP in return.  The AS-REP contains a TGT that's encrypted with the krbtgt's secret; and a logon session key that's encrypted with the user's secret.  Once again - LSA doesn't know the user's password anymore, so it cannot decrypt the session key.  It therefore passes the AS-REP to LSAIso for it to decrypt.

A critical point of understanding here is that LSAIso does not return the decrypted session key to back to LSA.  Instead, it re-encrypts it with a different key that only it knows.  The data that LSAIso passes back to LSA includes the encrypted TGT (nothing is different there), and a logon session key that's encrypted with a key that only LSAIso knows.

When the user wants to access a domain resource, it needs to send a TGS-REQ to the KDC.  This request must contain the encrypted TGT and an authenticator that's encrypted with the logon session key.  Since LSA cannot do this, it gives the TGS-REQ to LSAIso to encrypt the relevant portion like it did for the AS-REQ.

LSA receives a TGS-REP from the KDC which contains the service ticket and a new service session key that's also encrypted with the TGT's logon session key.  As you can guess by now, LSA must give the TGS-REP to LSAIso to do the decryption because it cannot decrypt the logon session key.

## No TGTs for you

From an attack perspective, you can dump encrypted TGTs but you'll see that the _KeyType_ is set to something like `*_credguard`.

![image](image removed)

Attempting to use the TGT for anything (e.g. asktgs) will simply fail.

![image](image removed)

Rubeus' normal mode of operation is to craft Kerberos messages from scratch and send them directly to a KDC on port 88 (this is already bad).  However, it cannot talk to LSAIso and therefore cannot access the TGT's logon session key.  The consequence of this is that a lot of Kerberos abuse primitives that we're accustomed to start to fall apart, particularly in relation to delegation attacks.  For instance, Credential Guard does not permit unconstrained delegation, so any tactics that rely on it (such as relaying) are no longer possible.  Constrained delegation & RBCD attacks are also more difficult to perform because the TGT is the lynchpin of them all.

Even if you are able to obtain a useable TGT, we cannot yet abuse S4U, etc, without sending raw traffic on port 88.  This is because Rubeus needs to craft Kerberos messages in very particular ways to abuse those configurations, and there's no known way to submit the requests via the LSA and achieve the same outcome.
