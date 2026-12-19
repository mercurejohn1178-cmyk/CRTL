# Disclaimer

> [!INFO] Info
> This course is written by Zero-Point Security, and they provide excellent materials. If you enjoy their course, please support them and take courses and certification with them, as their certifications are among the most valuable on the market. You will also benefit from more recent versions.

I decided to share this course for free, because there are a lot of people who would resell it, with no added value. Please, do not ask for PDF, PDF file format is not the main format offered by them. Finally, there is no need to always chase the "latest" version of the course, few months or years old is OK and should not be an excuse to not start learning; fundamentals of each topic (AD pentest, web pentest, SoC, Threat Hunting...) don't and won't change. If you want latest and most up to date content, you must find blogs, follow the news, read specialized websites.

Just a heads up on updates: If you're wondering if I have the latest updated version of this course, "bro do you have updated course?!!!", the answer is no. Sourcing these means dealing with other people's accounts, so grabbing constant updates just isn't feasible. Plus, you aren't missing much. Honestly, 95% of the core material in these courses stays exactly the same anyway.

Don't fall into the trap of wasting time looking for the "absolute last latest" files when you could just start studying now. Master the fundamentals with this, and once you're autonomous, you can catch up on the newest stuff through specialized blogs and research articles.

Enjoy, and never stop learning,

Tamarisk / @OffsecExam https://linktr.ee/offsecexam

# C2 Infrastructure

Throughout the entire [[/course/red-team-ops]] course, we operated with a single team server that was exposed directly to the target environment (i.e. simulated to be sitting on the Internet with a public IP address).  This is ok for learning, but it's not how C2 infrastructure should be deployed in a real-world engagement.

Red teams should consider how their activity and infrastructure appears from a blue team perspective, and identify weaknesses that they can leverage to disrupt their activity.  Consider a scenario where we have a single team server with Beacons talking out over HTTP(S) and DNS using the _bleepincomputer.com_ domain.

![image](image removed)

Now ask yourself what would happen to the operation if a blue team identified and blocked all outbound traffic to _*.bleepincomputer.com_.  The red team would lose all of their access and they'd be forced to start again from scratch.

The purpose of good C2 infrastructure is to make the operation as resilient as possible against blue team mitigations, and to prevent [information disclosure](https://www.vanimpe.eu/2021/09/14/identify-malicious-servers-cobalt-strike-servers-with-jarm/) that can aid a blue team in implementing those mitigations.  Two strategies to achieve this are to add redundancy and variety in the C2; and to put the team servers behind "redirectors" so that they're not exposed to the Internet.

Cobalt Strike is actually designed for operators to stand up multiple team servers for different phases of an engagement.  That could be one for initial access, one for long-term persistence, and one for post-ex activity.  Each team server should run a sufficiently different profile so that discovery of one should not lead to discovery of the other.

![image](image removed)

Imagine you gain initial access through a social engineering attack but the user became suspicious and reported it.  A blue team investigates, discovers your initial access payload, its indicators on disk, C2 domain, and so on.  They then move to block the domain, associated file hashes, and anything else they discovered.  However, unbeknownst to them, you already used the initial access to setup long-term persistence to another team server, which uses a different domain and payloads generated from a different profile, which they do not know about.

Instead of losing access, you use the long-term persistence to spawn new Beacon sessions directly to your post-ex team server, using yet another domain and C2 profile.

Similarly, if a post-ex activity gets detected, we can assume that the blue team will act on those indicators in a similar manner and effectively block the post-ex infrastructure.  However, because the post-ex indicators don't give away the long-term persistence, we don't get completely ejected from the target environment.  Rather than needing to start from square one, we only have to rebuild a small part of the infrastructure before we can resume the operation.

Such a setup may look more like this:

![image](image removed)

## Redirectors

In simple terms, a redirector is something that receives incoming traffic (e.g. HTTP/S or DNS) and forwards it to another host.  You can have 'dumb' redirectors that use simple tools to forward traffic (socat, iptables), 'smart' ones to forward traffic on a conditional basis (Apache, NGINX); and ones that use SaaS services like AWS Lambda or Azure Functions.

The main purpose of a redirector is to act as a buffer between blue teams and our team servers, mostly so they can't be directly targeted with port scanners, etc.  Redirectors that use SaaS may also provide reputational benefits, as C2 traffic to a legitimate _*.azurewebsites.net_ domain (for example) can have advantages over an arbitrary domain.

The goal of this chapter is to demonstrate how to setup different types of redirectors for HTTP traffic.
