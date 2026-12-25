# How does Vigil work?

[Türkçe](HOW_IT_WORKS.tr.md) · [PDF](HOW_IT_WORKS.pdf) · [README](../README.md) · Technical version: [Inside Vigil](INTERNALS.md)

If there were a night watchman inside your computer, what would they do? This document assumes that you know nothing about security or Linux. It explains Vigil from beginning to end: what it does, how it does it, and why it does it that way.

## 1. Honesty first

Vigil is a defence program for Linux computers. It watches how programs behave, stops what looks dangerous, and writes down in plain sentences what it did.

But it is still an **experiment**:

- No independent expert has checked it.
- Most of the code was written with AI coding tools, directed by one person.
- The mode in which it really stops dangerous programs has only run on test machines so far.

So do not trust an important computer to it alone. It is still a good example to learn from, because it explains each of its decisions and its code is open to everybody.

> **Does it use AI while it runs?** No. There is no model inside Vigil that makes guesses. The decisions come from 98 written rules that you can read and change.

## 2. Inside the computer: an apartment house

To understand the watchman, let us look at the building first.

- **Programs** are the people who live there. The browser, the music player, a game. Behind the scenes there are hundreds more you never see. A running program is called a *process*.
- **Files** are the things in the cupboards. Your photos are there, and so are your passwords.
- **The internet** is the street. Each door to the street has a number; these doors are called *ports*.
- **The kernel** is the building itself. It is the innermost part of the operating system.

![A computer as an apartment house: programs, files, kernel and internet](img/building.en.svg)

The most important point: no program can open a cupboard by itself. It tells the kernel "open this file", and the kernel opens it. To go online or to start another program, it has to ask the kernel as well.

> **Why does that matter?** If there is one place everybody must pass, that is where you put the watchman. This is why Vigil's eyes are in the kernel.

## 3. How does an attack go?

Not with a single key press as in films. Attacks move step by step.

![The five steps of an attack](img/stages.en.svg)

1. **It gets in.** A fake attachment, an easy password or a program without updates is enough.
2. **It runs.** It starts a program of its own.
3. **It stays.** It wants to start again when the computer does.
4. **It looks around.** What is valuable here? Can it get more power?
5. **It takes or breaks.** It sends your passwords away, encrypts your files for ransom, or puts your computer to work for somebody else.

Every step means asking the kernel for something. So every step passes the place where Vigil sits.

## 4. How is it different from an antivirus?

At the heart of a classic antivirus program is a list: "these files are bad". That works, but a list only knows what has been seen before. (Newer products add behaviour as well.)

![Looking at a list and looking at behaviour](img/two-ways.en.svg)

Vigil puts the weight on behaviour. It does not care about a program's name or looks; it asks "why does a game want to read the browser's passwords?". A thief can wear a disguise, but to steal, the thief still has to open the cupboard.

Vigil has a list too: the fingerprints of files known to be bad. If a file on it runs, or lands in your download folder, it is caught. The list is extra help; the real work is in behaviour.

> **What is bad about watching behaviour?** Sometimes an innocent program behaves strangely as well. That is a *false alarm*. Half of Vigil's design is an answer to this problem: putting clues together, leaving protected things alone, and being able to undo what it did.

## 5. Three parts: eyes, head, hands

Vigil is not one large program. It splits the work among three small ones.

![The eyes see, the head decides, the hands act](img/three-parts.en.svg)

> **Why not a single program?** Suppose an attacker manages to fool Vigil itself. The easiest part to fool is the head, because it reads everything the attacker writes. So the head has no powers at all and cannot go online. The hands, which do have power, do not interpret text from outside; they accept only short, fixed orders such as "freeze this" or "shut that door". If the head is taken over there is still damage, but it has limits.

## 6. The eyes: a watchman at the door

Part of the eyes runs inside the kernel itself. A feature of Linux called *eBPF* allows small, checked programs to be placed there. The kernel examines them before it accepts them: they cannot run for ever and cannot touch memory they are not allowed to.

These small programs see

- which program was started by whom,
- who connects to the internet, and which port is opened,
- who reaches for important files: passwords, cookies, keys,
- files being read and destroyed one after another,
- a program that suddenly gains the administrator's powers,
- anybody who tries to touch Vigil itself.

In some places they do more than look. They say "no":

![The browser may open its cookies, the game may not](img/at-the-door.en.svg)

> **What does it not see?** The messages you write, the content of the pages you visit, what is in your photos. Of the internet it sees only "which program connects where" and the site names that are asked for, and not always those. What it sees stays on your computer: nothing leaves unless you ask it to send you alerts.

## 7. The head: "Who is your mother?"

The same program can be innocent in one place and frightening in another. A *shell* is a good example. It is the program in the black window where commands are typed. If you opened it, it is nothing special. But if a program whose job is to show web pages suddenly opens a shell, somebody far away is probably steering it.

![The same shell, two families](img/family.en.svg)

On Linux every program is started by another program, so every program has a parent. Vigil keeps this family tree in mind all the time. Before it asks "what is this?", it asks "who started it, and who started that?".

> **Why does it not look at names?** Because names are free. A thief can write "Browser" on a badge. Vigil knows a program by the file the kernel really ran. A name or a command line can raise suspicion, but it can never earn trust.

## 8. The head: written rules

What counts as strange is written down in 98 rules. A rule looks like this:

![The parts of a rule and what they mean](img/rule-anatomy.en.svg)

In plain English: "If a shell has started, and its parent, grandparent or great-grandparent is a web server, that is critical. First freeze it, then end it."

47 of the rules only tell you something. The others step in, and many of them are gentler on a desktop computer, because there a person sits at the keyboard who does strange but innocent things.

> **Why written rules?** Because they can be read. If a decision is wrong, you find the sentence that is wrong, and change it or switch it off. "The computer thought so" is never the explanation.

## 9. The head: putting clues together

A visitor with bad intentions can do things that look innocent one by one. So Vigil collects clues that come from the same family, close together in time, in one file. That file is called a *case*.

![Three weak clues become one case](img/case-file.en.svg)

The same clue ten times over does not make a case more serious; only a **different** clue does. An administrator who repeats the same job should not be punished for it.

## 10. The arbiter: the voice that holds you back

When the head says "let us stop this", that is not the end. The proposal goes to an arbiter. The arbiter asks five questions, and if a single one fails, nothing is done.

![The five questions the arbiter asks in turn](img/five-gates.en.svg)

> **Why so careful?** Because a watchman who freezes your screen by mistake can be more trouble than a thief. And there is this: a clever attacker may try to use Vigil as a weapon and make it stop *your* programs. The list of protected things and the limit on how often it acts are there to make that harder.

## 11. The hands: freezing is better than killing

Vigil's favourite move is to freeze. A frozen program does not disappear. It stays exactly as it was: it does not go on, does not run away, does not send anything. Every program it started freezes with it.

![Taking back what was done](img/undoing.en.svg)

> **Why not kill it at once?** Because Vigil may be wrong. A frozen program can be thawed and goes on where it stopped; if there was unsaved text in it, the text is still there. Killing is for very clear cases, and there is no way back from it.

What else can the hands do? Forbid a file to run again, shut a port, cut off an address, put a file in quarantine. Beside each of these they note how to undo it.

## 12. "Before" and "after"

This chapter is short but important, because security products rarely say it.

![Stopped at the door, or caught in the act](img/before-after.en.svg)

Some things Vigil can prevent **before** they happen. It knows in advance which files are secrets and who may read them, so it keeps that door shut from the start.

Behaviour it recognises only **when it sees it**. To understand that a program is destroying your files, it has to see a few files destroyed. What happened until then has happened. Vigil makes the damage smaller, not zero.

## 13. First story: the free game

Let us see the parts work together. Vigil is running in enforce mode.

A *cookie* is a small note that reminds the browser that you are logged in to a site. Whoever steals it can get into your account without knowing your password. That makes this kind of theft very common.

![An attempt to steal cookies in four pictures](img/comic.en.svg)

What happened in the story?

1. The game asked the kernel to open the cookie file.
2. Vigil's program at the door saw that the game is not the browser. The file was never opened.
3. The eyes told the head. A rule matched, the arbiter agreed, the decision went into the logbook.
4. The hands froze the game and everything it had started.
5. You got a message. If the game really is innocent, one command takes it all back, and you give it permission.

> **And if it is a program I know?** You tell Vigil "this program may read this file". The rule goes on working for everybody else; only this program is exempt.

## 14. Second story: ransomware

Ransomware encrypts your files and asks for money to give them back. It is very fast: read, destroy, next.

![The first twenty files are lost, the rest are saved](img/ransom.en.svg)

Vigil counts how often a program *reads and then destroys* your personal files. After about twenty the pattern is clear, and the program is frozen.

> **Why not at the first file?** Because writing over a file that was just read is ordinary; that is what happens when you save a text. If it stepped in at the first file you would have false alarms every day. Twenty is a balance between being wrong and losing files. For the lost ones you need a backup. On computers that use *btrfs*, Vigil can also take a snapshot every hour.

## 15. Third story: a server on the internet

There is a hole in a company's web site. One night an attacker manages to run a command through it.

1. For the first time in its life, the web server starts a shell.
2. Vigil looks at the family tree: the shell's parent is the web server. The rule is critical.
3. The shell and its children are frozen and then ended. The web site itself keeps running.
4. In the morning the owner reads in the logbook what happened, with the time and the reason.

The first command did run. But the *second, third and tenth* command, which the attacker needs to settle in, look around and take something, did not.

## 16. The logbook: everything is written down

Vigil writes down every decision: what it saw, which rule matched, what it wanted to do, what the arbiter said, what was done. The sentences are in English and in Turkish.

But what if somebody changes the book?

![Each record carries the fingerprint of the one before](img/chain.en.svg)

Every page carries the fingerprint of the page before it. Whoever changes a page in the middle breaks the chain.

> **Is that enough?** Not quite. Somebody who is administrator of the computer can write the whole book again. So, if you want, Vigil sends alerts to your phone and puts a fingerprint in them. That one is outside the computer now and cannot be removed from there.

There is also a rule about the order: first write, then act. Even if the power fails, nothing that was done is missing from the book.

## 17. Shadow mode: watch first, trust later

After it is installed, Vigil touches nothing. This is called *shadow mode*.

![Shadow mode and enforce mode](img/modes.en.svg)

> **Why does it not protect right away?** Because every computer is different. A backup program you use may look like a thief to Vigil. It is better to learn that before the program is stopped. For a week you read the list of "I would have done this", correct what is wrong, and then decide.

## 18. Who guards Vigil?

A clever thief deals with the watchman first. Therefore:

- The kernel refuses attempts to end Vigil's programs, to interfere with them or to slow them down.
- If a program tries to drown it in events, that program's events are limited; important news has a way of its own.
- If somebody changes Vigil's files, it raises an alarm.

But two doors are left open on purpose. The administrator of the computer can always stop Vigil. And if Vigil crashes, doors do not stay locked; they open as they did before.

> **Why not keep them locked?** If a broken watchman kept you out of your own computer, that would be a disaster too. When Vigil breaks, the computer is unprotected but usable. This is called *failing open*.

## 19. What can it not do?

![How Vigil stands against attackers of different strength](img/limits.en.svg)

It has to be said plainly:

- Whoever controls the kernel gets past Vigil. The watchman is inside the building; if the building changes hands, there is nothing left for the watchman to do.
- If a program that is allowed to do something is itself fooled, for example by a bad extension in your browser, Vigil takes it for the browser.
- It cannot bring back a secret that was copied earlier.
- It may not notice a bad program that does nothing strange.

And nobody has measured yet how often it is wrong.

## 20. It is not enough by itself

![Layers of defence that complete each other](img/layers.en.svg)

Security is like slices laid on top of each other. Each slice has holes; as long as the holes do not line up, nothing gets through. Vigil comes in when the slices in front have been pierced. It is no reason to give up updates, good passwords or backups.

## 21. If you want to see it yourself

Try it in a virtual machine first. The [README](../README.md) says how to install it. These commands will help you most:

| Command | What does it do? |
|---|---|
| `vigil status` | Is it running, and in which mode? |
| `vigil tui` | A live screen |
| `vigil decisions` | Reads the logbook |
| `vigil cases` | Lists the cases |
| `vigil report` | What would it have done in shadow mode, and what looks like a false alarm? |
| `sudo vigil undo --case 42` | Takes back everything that was done in case 42 |
| `sudo vigil panic-off` | Takes back everything and returns to shadow mode |

If you do not like terminals, there is a desktop application too, called `vigil-gui`.

## 22. Questions people ask

**Does it slow my computer down?** Reading files is not affected. Starting a program takes a few ten-thousandths of a second longer. At rest it uses about one two-thousandth of a processor.

**Does it run on Windows?** No. It is built on features of the Linux kernel and needs version 6.1 or newer.

**Does it read my files?** The scanning part looks into programs that run and files that are downloaded, and compares them with known bad ones. It does so on your computer and sends them nowhere.

**Does it send anything to the internet?** Not by itself. It downloads the lists of bad files if you want it to. It sends alerts to your phone if you want it to. You switch both on yourself.

**What if it freezes the wrong thing?** `sudo vigil undo` takes it back. If the computer cannot be used at all, writing `vigil.disable=1` at boot keeps Vigil off completely.

**Does it replace commercial products?** No. The [comparison](COMPARISON.md) says openly when another tool is the better choice.

**What does the name mean?** *Vigil* is Latin for awake, or a watchman. The night watch of ancient Rome were the *vigiles*.

## 23. A small dictionary

| Word | Meaning |
|---|---|
| Kernel | The innermost part of the operating system; every request goes through it |
| Process | A program that is running |
| Shell | The program that runs the commands you type |
| Port | A numbered door at which visitors from the network knock |
| root | The administrator's account, which may do everything |
| Cookie | A note a site leaves in the browser so that it knows you again |
| eBPF | The way to place small, checked programs in the kernel |
| Case | The file in which related clues are collected |
| Arbiter | The part that checks a proposed action with five questions |
| Shadow mode | The mode in which Vigil sees and writes but does not touch |
| Enforce mode | The mode in which Vigil really steps in |
| False alarm | Something innocent that is taken for a danger |
| Quarantine | Where a suspicious file is put, so that it can be brought back |

If you are curious now, the next stop is [Inside Vigil](INTERNALS.md). It is the same journey with the real names and the real numbers.
