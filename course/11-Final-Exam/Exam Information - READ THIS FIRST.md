# Exam Instructions

## The exam scenario

The instruction panel of the exam lab will present you with an operational objective that you must aim to achieve; and the rules of engagement which will detail any restrictions such as off-limit hosts, etc.

**You will fail the exam if you generate an alert on an off-limit host, even if you achieve the operational objective.**

The resources panel will allow you to access your Attacker Desktop and a 'foothold' machine on the internal network from which you may start the engagement. This is an assume-breach scenario where you will not have a Beacon pre-running, but access to this machine to run one manually. This may require you to bypass host-based defences first.

## Grading

You may submit your exam for grading at any time by clicking the **Submit** button at the bottom of the instructions panel. This will end your exam permanently.

**Do not navigate away or close the page while the exam is being graded.**

After the exam has been graded (which can take several minutes) you will be presented with a report that details your total score breakdown, including any OPSEC mistakes that led to a deduction in points. This information can be used to help you improve should you need to retake the exam.

## Exam scoring

The maximum score possible is **18** and the minimum score required to pass is **16**.

Achieving the operational objective is worth 10 points, so it is not possible to obtain a passing score without achieving the objective that was presented to you.

The remaining 8 points are awarded based on your OPSEC discipline. It is not enough to simply achieve the objective - _how_ you do it matters. Performing 'perfect' OPSEC will net you all 8 points and the associated bragging rights. OPSEC 'failures', such as getting detected by EDR, will reduce your total OPSEC score.

**You will fail the exam if your OPSEC score drops too low, even if you achieve the objective.**

### Criteria

Your OPSEC is assessed based on the following high-level criteria:

- Module loads from suspicious memory.

- Suspicious remote memory allocations.

- Threads pointing to suspicious memory regions.

- Suspended processes from suspicious memory.

- Suspicious lateral movement indicators.

## Cooldown

There's a 7-day cooldown before you can attempt the exam again. This is purely to prevent people spamming back-to-back launches, so you need to ensure you're making a genuine attempt at the exam when you launch it.

You must be active within the environment for the first 15-20 minutes before you'll be able to save your progress as described above. Do **not** launch the exam unless you're ready to tackle the attempt. Launching the exam and then immediately closing it will terminate the environment, and it will still count as an attempt.