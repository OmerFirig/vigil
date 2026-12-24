# Vigil and other tools

[README](../README.md) · [Threat model](THREAT_MODEL.md) · Sources read on 2026-12-24

What similar open-source tools do, and when you should use one of them instead.
The table repeats what each project's own pages say; "not stated" means the
pages I read are silent, not that the tool cannot do it. I have not run the
tools side by side: there are no detection rates or timings here. Corrections
are welcome.

**In short:** for containers, fleets or production, use one of the tools below.
They have users and teams behind them. Vigil is an experiment by one person for one
machine, desktop or small server, with two aims I did not find together on those pages: rules
that are ready to use without writing a policy, and responses that can be undone.

| | Stops before or after | Mechanism | Made for | Ready-made rules |
|---|---|---|---|---|
| [Tetragon](https://tetragon.io/docs/concepts/enforcement/) | both: `Override` returns an error and the operation does not run; `Signal` kills, and the docs warn that the operation may complete all the same | eBPF in the kernel | not stated there; known from Kubernetes | you write a policy |
| [Falco](https://falco.org/about/faq/) | detects and alerts | kernel module or eBPF, on system call tracepoints | Kubernetes, VMs, bare metal | yes, a default rule set |
| [KubeArmor](https://docs.kubearmor.io/kubearmor) | restricts what a policy names | AppArmor, SELinux or BPF LSM | Kubernetes, containers, VMs, bare metal | templates from the community |
| [Tracee](https://aquasecurity.github.io/tracee/dev/docs/security-model) | detects | eBPF, LSM hooks for data that cannot be changed under it | containers | signatures |
| [fapolicyd](https://github.com/linux-application-whitelisting/fapolicyd) | before: the program waits for the answer | fanotify, trust database | single hosts | yes: only known programs and libraries |
| [OpenSnitch](https://github.com/evilsocket/opensnitch) | asks about outbound connections | not stated in the README | desktops | asks the user |
| [SeaBee](https://code.nsa.gov/seabee/capabilities) | before | BPF LSM | protecting other eBPF tools | a policy for each tool |
| **Vigil** | before for what is on a list and for saved secrets; [after](THREAT_MODEL.md#what-each-response-guarantees) for behaviour | BPF LSM, cgroup v2, nftables | one host, desktop or small server | yes, 98 rules |

## Where the others are better

- **An allow list is stronger than rules about behaviour.** fapolicyd refuses a
  program nobody has approved. Vigil lets the first run of an unknown program
  happen and reacts to what it does. If you can say in advance what may run on a
  server, use an allow list.
- **A policy for one known service** is better written for SELinux, AppArmor or
  KubeArmor. They refuse before anything happens, and are far better tested.
- **Many machines.** Falco, Tetragon and KubeArmor send events to a central
  place and know pods and labels. Vigil knows one host.
- **Protecting an eBPF agent from root.** SeaBee makes this its whole purpose, for any tool, and
  lists its own open gaps. Vigil protects only itself, and root can still stop
  it through systemd.
- **Trust.** Vigil has had no independent audit, and next to nobody has used it.

## What Vigil tries differently

- **Every containment can be taken back, except a kill.** A frozen process goes on
  where it stopped, a file returns from quarantine, a port opens again. That
  makes a false alarm cheaper. I found no undo in the pages above.
- **It says how far each response reaches.** [One table](THREAT_MODEL.md#what-each-response-guarantees)
  states which responses come before the act and which after, and what each
  leaves open.
- **Secrets of a desktop.** Browser cookies, keyrings and wallets are refused in
  `open()` to every program that does not own them, by a rule that ships
  with the tool.
- **Listening ports.** Every new listener gets a decision; a port can be shut and
  opened again.

## Same problem, same mistakes

These tools share the kernel, and so its traps. The TOCTOU race on system call
arguments that Tracee describes is why Vigil decides in LSM hooks. Tetragon's
warning about signals holds for Vigil's freeze: it comes after the act. And
[events lost to preemption](KERNEL_NOTES.md#1-a-preempted-tracing-program-hides-events-of-other-tasks)
concern every tool with tracing programs on Linux 7.

Research goes further: [BPFence](https://arxiv.org/abs/2609.13930) (2026) checks
policies over time ("this after that") inside the kernel. Vigil does the same in
user space, with rules over the process tree, and so later.
