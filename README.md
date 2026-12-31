<div align="center">

# µShield

**A neutral policy engine and synthetic task runtime.**

Closed by default. Every open is a rule.

<sub>C11 · Linux 6.x · x86-64 first · module GPL-2.0 · userspace MIT · WIP</sub>

No hypervisor and no booted guest OS kernel. Real kernel modules and drivers
run unmodified in a Ring 3 synthetic kernel under policy. The CPU's MMU is the
memory firewall, a Ring 3 policy engine decides every host-facing operation,
and a small host driver enforces the cached answer at native speed.

[What](#what-is-µshield) · [Why](#why-µshield) · [How](#how-µshield-works) · [Architecture](#architecture) · [Policy](#policy-and-the-default-box) · [Tasks](#tasks-and-os-personalities) · [Cross-OS](#cross-os-and-wsl) · [Using It](#using-it) · [Development Log](#development-log)

</div>

<p align="center">
  <img src="examples/terminal.svg" alt="Building, loading, testing and unloading µShield" width="760">
</p>

> **Note:** Starting with v0.4, AI assistance is used to accelerate iteration;
> every change is still designed, reviewed, tested, and benchmarked to the same
> standard.

---

## What is µShield

**µShield is a highly configurable software isolation engine.**

It places software inside a **box**: an isolation scope with its own tasks,
memory views and policy. A box starts as an empty universe. It has no host
files, devices, network, services or other tasks unless policy explicitly adds
them, and an unlisted operation is denied. This is the core inversion: a
program does not begin with the whole machine and lose privileges. It begins
with nothing and receives exactly what the policy opens. It is not a container
runtime or a VM: a box is not a Linux namespace, and there is no hypervisor or
booted guest OS.

**Policy is the product.** Policy is a set of rules scoped to the Supervisor, a
group, a task or a box. A rule can `ALLOW` an operation, `DENY` it, `KILL` the
offending task, `HOOK` it for observation, `EMULATE` it by returning a
handler's result in place of the real operation, or `LOG` it. Rules are live:
changing one creates a new policy generation and takes effect on work that is
already running, without rebuilding the workload.

**Use and discovery are separate decisions.** Policy controls what a task can
do with a resource and also what listings, metadata and enumeration reveal about
it. A rule can allow opening a path while keeping it out of directory listings
and `stat`, or report a network port while denying connections to it. That is
why hiding a resource cannot be left to a single open check, and why opening
one does not accidentally expose the rest of the host. Both axes are part of
the same policy.

**Allowed is native.** Mediation is not emulation. Once a rule allows an
operation, it can run directly on the CPU under hardware page permissions, with
the driver enforcing cached decisions. A GPU, raw device or host kernel service
can pass through at full speed. Only denied accesses, intercepted operations and
emulated answers go through the policy engine. The native fast path is what
makes fine-grained policy practical: the boundary is explicit, but the steady
state inside it is close to the cost of running without µShield.

**Real software, unmodified.** An OS personality supplies the guest view,
Linux first and Windows as a separate personality, and an optional pure
translator maps its operations when guest and host OS differ. A Ring 3
synthetic kernel exposes a real kernel ABI, so unmodified Linux kernel modules
and Windows drivers can load into it without a hypervisor or a booted guest OS.
Host access remains policy: an empty box denies it, while a grant can expose
the whole box or, with a delegation capability installed by the Supervisor or
host root, the entire host.

**Boxes compose without becoming separate machines.** A box can contain another
box: the inner box stays on the same execution plane, the outer policy bounds
what it can be granted, nesting is only a scope relation in the one policy
engine, and processes inside see only their own box, never the enclosing
scopes. Across boxes, groups apply policy overrides to whole boxes and
individual tasks, while shares grant one concrete resource to a specific box or
task without merging their scopes. One Supervisor owns the global policy;
Owners control what they create; ACLs delegate limited authority to other
principals.

This is the target model. µShield is still an early prototype, not the finished
runtime; the Development Log records what exists today.

---

## Why µShield

Every mainstream isolation system has a real boundary and a real bill. The
boundary may be the host kernel, a hypervisor, a user-space kernel or a
syscall filter. The bill is paid in start time, memory, device support,
observability, policy granularity, operational complexity or the size of the
trusted code. µShield exists because those choices are often forced on users
who want a smaller, more direct, more controllable boundary.

### Containers are a process tree with a shared kernel

A Docker container is not a hardware or kernel boundary by itself. It is a
host process tree with namespaces, cgroups, seccomp filters, capabilities,
LSMs and a set of privileged helpers around it. That makes containers fast,
small and familiar, but it creates several hard limits:

- **The host kernel is the boundary.** Every admitted syscall executes in the
  same kernel as the host. A bug in a reachable filesystem, network, io_uring,
  keyring, BPF or driver path is a kernel bug reachable from inside the
  container. Namespaces decide what names the process can see; they do not
  give the process a separate kernel or a smaller safe syscall ABI.
- **The allowed syscall surface is broad.** Default seccomp profiles still
  admit hundreds of calls. Tightening them is manual, application-specific and
  often breaks useful workloads. Seccomp is a filter on syscall numbers and
  scalar arguments, not a general policy over resolved paths, dynamically
  opened objects, per-task grants, discovery views or emulated replies.
  LSMs add object checks, but they are kernel-specific, not a portable neutral
  operation model, and they still leave admitted calls inside the host kernel.
- **The runtime adds privileged code.** `runc`, containerd, shims, CNI
  plugins and OCI hooks sit between the user and the workload. Some run as
  root or with broad capabilities. That stack is useful, but it is more code
  with its own CVE history and more moving parts to configure and audit.
- **Sharing is coarse.** Namespaces are mostly all-or-nothing boundaries.
  Exposing a single host socket, directory or device, or connecting two
  containers, normally means bind mounts, passed file descriptors, extra
  network plumbing or a custom runtime integration. The container is the unit
  of sharing, not the process. Try to express something more precise: only
  process A in container A may reach a port in container B, while every other
  process in container A must neither see nor use it. Or connect one process in
  container A to one process in container B over a pipe or stdin, with no other
  process on either side able to see or use it. Containers have no native way
  to express either request. Achieving it requires chains of bind mounts,
  descriptor passing, proxy processes, network namespaces, socket activation
  and runtime hooks. That is fragile plumbing, easy to get wrong and rarely
  worth maintaining, so in practice most deployments give up and widen access.
  It is the difference between a scalpel and a hammer. Separating discovery
  from access is not a native container concept either.
- **Control is outside the boundary.** Changing policy means restarting or
  recreating a container, updating a profile or attaching external tracing.
  You do not get a live, per-resource `ALLOW`/`DENY`/`HOOK`/`EMULATE` table
  with discovery views, per-task grants and a stable generation model.
- **The boundary is Linux-shaped.** Namespaces, cgroups and seccomp describe a
  Linux host and a Linux process. They do not give a neutral model for a
  Windows personality or a later Windows host backend.

User namespaces, rootless containers, hardened seccomp profiles and a strong
LSM improve the situation. They do not change the fundamental fact: an
admitted container operation still enters the host kernel, and the policy
surface is the container stack's surface, not a closed-by-default per-resource
grant model.

### VMs have a stronger wall and a heavier machine

A VM gives a genuinely different boundary. The guest runs its own kernel, and
the hypervisor isolates guest physical memory and CPU state from the host. That
is the right tool when the threat model requires a full unmodified guest OS
kernel boot or hardware-level separation. It also has costs that cannot be
optimized away:

- **A full kernel boots.** The guest kernel, page tables, drivers and device
  probing are part of every start unless you use a specialized unikernel or a
  snapshot. Start time and memory footprint are larger than a native task,
  even when the hypervisor is KVM or Firecracker.
- **Devices become a second operating system.** Virtio, emulated devices and
  device passthrough are a large surface. GPU use, DRI, VFIO and DMA add more
  setup and more failure modes. The virtual device model is part of the
  trusted or semi-trusted path, and one emulation bug can matter.
- **The hypervisor is a large TCB.** KVM, QEMU, Firecracker, VirtualBox,
  VMware and Hyper-V are substantial pieces of engineering. Their isolation is
  strong, but the attack surface and configuration surface are massive.
- **Policy is at the machine boundary.** The VM boundary decides whether a
  virtual device or host resource exists. It is not a per-syscall, per-object,
  per-discovery policy plane inside the guest. Fine-grained observation and
  control usually needs a guest agent, an in-guest kernel module, tracing or a
  debugger. The VM does not natively give you a live `emulate()` for one guest
  operation while leaving the rest of the guest native.
- **Cross-OS and integration are heavy.** Running a Windows or Linux image
  means carrying that OS's drivers, updates, boot process and guest
  integration. GPU and device sharing are possible, but rarely as simple as
  adding an explicit policy grant to an ordinary task.
- **Nesting and cloud constraints.** A VM is a machine, not a lightweight
  scope you attach to a task. Putting one isolated environment inside another
  means nested virtualization, which depends on CPU features, hypervisor
  support, instance type and provider policy; on many cloud instances it is
  unavailable or disabled. Host-level device access is similarly
  environment-dependent and may sit outside the tenant's control. Each
  additional layer is another guest to boot and manage, with its own memory,
  devices, updates and failure modes. A hierarchy of isolation boundaries
  should be cheap, local and attachable to individual workloads, not a stack of
  virtual machines.

Hardware isolation sounds reasonable on paper, until you look at what it
actually takes to get it. The whole setup starts from not trusting the OS, so
instead of shrinking the stack and its attack surface, it piles a completely new
layer on top: a full guest kernel, drivers, device models, and a patchwork of
separate pieces bolted together just to keep the two sides apart. The hypervisor
holding it all up is no smaller or cleaner. It is a massive codebase with its own
long CVE history, and when someone compromises it, the blast radius is even worse.
A hypervisor escape puts the attacker in Ring -1, directly below the operating system
itself. That is the contradiction: trying to escape trust in one OS by resting
everything on a much larger privileged layer that has been attacked repeatedly.
If the whole point is limiting what you have to trust, that is a bad trade.

### User-space kernels and syscall reimplementations

gVisor-style systems replace one kernel with a second implementation of it in
user space. They intercept the guest's syscalls and reimplement the Linux ABI,
usually in a garbage-collected language such as Go. The cost is structural, not
an implementation detail: every syscall must cross into the intercept layer, be
decoded, checked and serviced by a shadow kernel with its own filesystem and
network stack. That path is the boundary, and it is also the hot path. The Linux
kernel keeps changing, so the shadow kernel needs continuous maintenance just to
keep up with an ABI it does not own.

The model is also almost always same-OS. A Linux user-space kernel runs Linux
workloads; you cannot run Windows inside it without reimplementing the Windows
ABI as well. It does not become a neutral policy engine over native operations,
and it does not give a per-task configurable cache and a native fast path by
default. The design answer is "write another kernel in user space", which is a
massive amount of overhead and permanent compatibility work, not a smaller
policy layer.

A `ptrace`-based sandbox has the same mismatch. The tracer stops at every
syscall, injects signals and relies on attachment, which makes the boundary easy
to detect through `TracerPid`, parent relationships and timing, and easy to break
through ordinary anti-debugging behavior. That is a debugging interface, not a
production isolation boundary.

### Seccomp, LSM or capabilities alone

A seccomp profile can reject a syscall number. An LSM can add an object check.
Capabilities can drop a privilege set. Each is useful, and µShield does not
replace them in a host's defense-in-depth, but none of them is a complete box:

- they do not create an empty universe with its own views and identity;
- they do not give a task a synthetic kernel or a guest process table;
- they do not separate discovery from use at the engine level;
- they do not give every operation a live, inspectable decision, a handler
  hook or a fabricated reply;
- they do not make a resolved host object a capability with generation,
  rights, size and revocation;
- they do not provide a neutral model above Linux and Windows syscalls.

### What µShield gives instead

µShield is small and fast because it does not add a second machine or rewrite
the workload. Nearly all execution stays native:

1. **The CPU is the memory firewall.** Page permissions are checked in
   hardware on every fetch, load and store. µShield does not reimplement
   memory protection in software and does not instrument each instruction.
   Forbidden pages fault; allowed pages run at normal hardware speed.
2. **Enforcement is event-driven.** Syscalls, page faults, hardware
   breakpoints, privileged faults, single-step and the timer are the only
   places control leaves native execution. The policy engine is not involved
   in every instruction and is not in the kernel. The host backend driver
   enforces the compiled state and reports faults, user writes and events
   directly to the policy engine; a hook, emulation or unresolved decision goes
   to the engine.
3. **The default box is empty.** No policy means no host resources, no host
   visibility and no host access. Hardening is the starting posture, not a
   collection of optional flags. A transparent host mirror is an explicit
   preset, not the engine's starting point. This removes the long list of
   implicit host bindings that a container user has to remember to close.
4. **Policy is per resource and per axis.** Use and discovery are decided
   separately. A box can use a host file without exposing it in listings, or
   expose a path as metadata while denying access. It can allow, deny, kill,
   observe, emulate or log. Granularity is not limited to "this namespace" or
   "this process may open files": the rule names the object class, operation
   and scope that the policy model understands. The host backend driver and
   policy engine together act as a second CPU: policy decides what the real
   CPU may execute and what it may touch, and the hardware has no choice but
   to stop when the answer is not already enforced.
5. **Sharing is a first-class grant.** A share names one concrete resource and
   one recipient, a box or a task, with explicit rights and a separate
   discovery answer. It can connect box to box, task to task, task to box, task
   to host or box to host. A grant to one task does not widen its siblings or
   its whole box, and mutual sharing is a grant in each direction. Groups apply
   policy overrides across whole boxes and individual tasks: resolution folds
   from the baseline through box and task rules, then group rules, up to the
   Supervisor's ceiling.
6. **The runtime defines what a resource is.** Policy governs both use and
   discovery, so it can reshape the resource view rather than only allow or
   deny it. It can replace a process's file descriptors or add new ones that
   refer to an open host file or a live port. It can make a named resource
   point at an address such as `10.0.3.2`, route a path like `/data` to a port
   on another machine, or make writes to a local-looking path land in
   `~/log.txt`. The guest sees ordinary files, sockets and names; the policy
   engine decides what they actually connect to and what they look like.
7. **Passthrough is allowed without losing the model.** Opening a resource
   does not force it through an emulator. An `ALLOW` rule can give a task the
   real GPU, a raw device mapping or a host kernel service at native speed with
   real discovery. Policy can also hide discovery, deny use, observe the path
   with `HOOK`, replace the result with `EMULATE` or present another driver.
   Observability is proportional to what the policy mediates, not an
   all-or-nothing global mode.
8. **Control is live and is ordinary C: your C.** The policy engine, resolver
   and `HOOK`/`EMULATE` handlers run as host Ring 3 C code, and the handlers are
   your code, not fixed features compiled into µShield. You write an ordinary C
   function and register it as a callback; the policy engine calls it while the
   workload is already running. A live handler stays in the registering process.
   If its bytes are submitted to the driver so it outlives that process, the
   driver records the 8-byte code hash and full credential snapshot from the
   user's `/dev/ushield` request. One callback agent forks a dedicated worker
   per callback; the driver verifies the child's code hash, seals its pages,
   queues the credential snapshot and grants the agent a worker-bound kill
   permission, so the agent can invoke
   it, read the result and terminate it directly without another kernel round
   trip. It has no user credentials, µShield delegation or driver handle, and
   cannot signal any other process. A compromised policy engine or agent cannot
   invent a UID or replace the bytes. Changing a rule or registering a handler
   does not rebuild the kernel module or restart the task. New generations
   invalidate stale cached decisions and a failed validation denies rather than
   reusing an old allow. The trusted kernel driver stays small enough to audit
   because it enforces decisions instead of evaluating them.
9. **The host boundary is delegated, not ambient.** Host access is off by
   default. Only the Supervisor, which is the host root under another name, can
   enable it, and only for named boxes or tasks. Root receives supervisor
   authority for free and without authentication, for one reason only: so root
   cannot lock itself out of its own system. A non-root process becomes
   supervisor only through explicit policy, currently a password and later a
   pinned identity. Because supervisor and root are the same authority on the
   host, a compromised supervisor is a root compromise by definition, not a
   user-space escalation. The driver identifies the policy engine by its
   executable path, never by name, argv, environment or claim. The path is
   owned by the ushield user and writable only by that user; root can change
   it. Exactly one policy-engine connection is accepted. No instance list, PID
   selection or token is exposed. If an impostor connects first it can only
   block the endpoint, a small DoS; it gains no authority, and root can evict it
   and treat it as an IOC. The path only selects the message endpoint; the
   kernel module trusts nobody, not even the ushield process.
   A policy decision alone is not enough: the driver checks its own record of
   the box, task, operation, concrete object, rights, size, policy generation
   and expiry. The policy engine cannot install, widen or revoke a
   delegation capability; that is a separate supervisor-authenticated control
   operation. Guest code, an OS personality and an optional translator never
   hold the driver handle or a raw host syscall path. This is defense in depth
   against µShield's own user space: a memory corruption bug in a handler,
   callback agent or policy engine cannot turn a narrow grant into arbitrary
   host privilege, because the backend only performs effects already recorded
   in a box-scoped capability. Zero trust applies to every component. The
   deliberate exception is root and supervisor, and that is the only part of
   the project outside zero trust. Host root can always replace the trusted
   path or callback-agent identity, or patch the module itself; that door
   exists so root cannot be locked out, and forcing it requires host root
   rather than user space. Every delegation is explicit and traceable, so a
   broad or mistaken grant is visible and revocable.
10. **There is no guest boot or container-daemon stack.** The core model is a
    box, a task, a policy and one global execution schedule, not an image boot
    plus an OCI runtime plus a network plugin plus an agent. The design adds no vCPU, no
    VMCS, no vmexit and no virtual device model. Operational setup is meant to
    be a module, a policy engine and a rule set, not a whole machine. Real
    kernel modules and drivers still run: the synthetic kernel presents their
    kernel ABI in Ring 3, so they load without patching and receive the box or
    host access the policy grants.
11. **Nesting is a scope, not a second install.** A box can contain another
    box without installing µShield inside the outer box or adding a hypervisor.
    The inner box lives on the same horizontal execution plane and is bounded
    by the outer box's scope: the outer policy is an outer bound, and the inner
    policy can only narrow it further. There are no two daemons, runtimes or
    control planes to wire together. Nesting is a scope relation inside one
    policy engine, which alone decides what may execute, what is visible and
    what is accessible. Containment for nested workloads, nested sandboxes and
    µShield-inside-µShield setups comes from that scope relation, not nested
    virtualization or a separate engine stack.
12. **The box is a first-class object of visibility.** Tasks, memory maps,
    guest state, descriptors and rules live in the runtime's own structures.
    The supervisor can pause, inspect, dump, clone and resume a task without
    attaching `ptrace`, and the policy plane can observe each mediated
    operation and run an ordinary C handler for one resource at a time.
    Container runtimes normally leave this to external tracing or in-container
    agents, and VMs leave it to guest agents or hypervisor introspection. The
    same boundary that enforces a rule also reports and manipulates the object
    the rule names.
13. **The trusted core is much smaller than a VM stack, with more flexibility.**
    A VM trusts a hypervisor, virtual firmware, device models, a virtual switch,
    a guest OS and often a host userspace stack. µShield's TCB is the small host
    driver, the narrow path/connection check and the driver's own capability
    records; policy and handlers are ordinary Ring 3 C. That smaller TCB does
    not cost flexibility: the same engine can be a closed sandbox, a transparent
    host mirror, a cross-OS runtime or the base for a VM product, because
    resources are capabilities and views rather than emulated hardware.

On size and setup, a box is a set of tasks, mapped pages, policy generations
and task contexts, not a booted guest kernel plus a virtual device graph.
Starting a native task is task creation and page mapping, not a kernel boot.
The user-facing model is a box, a rule set and a run command, not an image
build, an OCI runtime stack, a network plugin and a guest agent. The engine is
designed to be easy to adopt for a native workload because it does not ask
the workload to change its bytes or run inside another kernel. That is a target
property of the architecture; the current transitional tree still carries the
namespace launcher and in-kernel policy store described in the Development Log.

### Comparison at a glance

| System | Main boundary | Starting posture | Policy granularity and control | Main cost |
| :--- | :--- | :--- | :--- | :--- |
| Docker / namespaces | Shared host kernel; namespaces, cgroups, seccomp, LSM | Host-like process tree with namespace restrictions | Syscall filters, LSM hooks, namespace and mount configuration; live per-object `HOOK`/`EMULATE` is not its model | Host-kernel exposure, privileged runtime stack, coarse sharing, Linux-only shape |
| VM / hypervisor | Hardware virtualization and a separate guest kernel | Own guest machine inside a VM | VM-level devices and resources, plus guest agents or in-guest tools for fine control | Guest boot, memory, virtual devices, hypervisor complexity, GPU and integration cost |
| gVisor / user-space kernel | Syscall interception and a user-space kernel | Application sandbox with a reimplemented kernel ABI | Per-syscall interception inside the user-space kernel, not a neutral host-resource policy plane | Syscall hot path, ABI coverage, user-space kernel complexity |
| seccomp, LSM or capabilities alone | One check layer inside the host kernel | Host process with filters or reduced rights | Syscall numbers, selected object hooks or privilege bits, not a complete box and resource model | Cannot provide isolation, views, discovery or emulation on its own |
| µShield (target design) | MMU page permissions, event-driven host backend and Ring 3 policy engine | Empty universe and deny baseline | Neutral per-resource rules, use and discovery, groups, shares, live generations, `HOOK`/`EMULATE` in C, capability-checked passthrough | Ring 3 upcalls for complex decisions, hook/porting constraints, early implementation; not a full unmodified-OS VM |

### What hardened by default means, and what it does not

Hardened by default is a statement about who chooses, not a promise that nothing
can go wrong. A box has no host resource and no host visibility until a rule
opens it, so the reachable surface is exactly what you decided to expose. If a
rule opens a path into a vulnerable filesystem driver, that vulnerability is now
in the box's blast radius because you exposed it. If a box uses an allow-all
transparent preset, it has the host's exposure by construction. Neither is a
hole in the model: policy is doing exactly what it was told, and narrow
exposure has to come from a narrow policy.

A host grant is no different. Ring 3 kernel code is not harmless because it runs
at CPL3. A real module or driver can reach the whole box and, with an explicit
host grant, the entire host as if it were running outside, including devices,
raw mappings and host kernel services. That is allowed passthrough, not a model
violation. Hardware keeps the code at CPL3 and the driver checks the capability
record, so the module cannot directly write a host page table or disable
interrupts; those effects pass through the backend. A memory corruption bug in a
host driver itself remains a host compromise, which is why the driver is small
and why the grant is explicit.

None of this is free, and it is not meant to be invisible. Every mediated
operation pays a hardware event and, when the cached answer is not enough, a
Ring 3 decision. A hook or emulation handler can run C on every matched event.
Timing, cache, TLB and fault-count side channels remain observable where policy
does not synthesize them. And that is the point: allowed native work runs at native
speed, and only what you choose to deny, inspect, replace or synthesize pays at
the boundary. An emulation handler is slower than passthrough by design; if you
want native speed, you allow the operation natively. You are not choosing
between full access and no access: you hold both the access and the granularity
over everything the task touches, down to the individual resource, operation,
process and discovery answer.

### Who should choose µShield

Everyone. There is no workload category excluded by the design. Whatever you
want a computer to do, the same primitives recur: tasks, policy and resource
views. That is enough to build the systems people currently reach for separate
products to get, and to build them on one neutral engine instead of beside it.
QEMU, Firecracker, VMware and VirtualBox can be rebuilt on top of µShield's
execution and trap model. Docker's image and execution path can be rebuilt on
top of it. GDB and a fuzzer can be rebuilt on its hardware traps and live
synthesis instead of `ptrace`. The boundary can be tiny for a sandbox, invisible
for a trusted workload, or the foundation for a full product.

The upcoming µSystems projects are being built to prove exactly that:

- **`uvm`:** A VM product layer built on top of µShield with a
  QEMU/VMware/Proxmox-style interface, OS templates, visual resource wiring,
  snapshots, downloadable images and cross-OS execution, including Windows API
  compatibility. µShield stays neutral; `uvm` owns guest OS and VM semantics.
- **`udocker`:** A Docker-compatible frontend for pulling, packing, unpacking
  and running images. Docker is used only for image handling and packaging; the
  execution substrate and policy enforcement are µShield.
- **`udb`:** A next-generation debugger driven by µShield's execution runtime,
  hardware memory traps and live syscall synthesis instead of slow `ptrace`
  single-stepping.
- **`ufuzz`:** A native-speed fuzzer that pairs MMU fault catching with
  deterministic `emulate()` fault injection across files, sockets and syscalls.
- **`ushield-http`:** A thin HTTP API and Web UI front end, the former
  `ushieldd` HTTP worker, now its own project. It is not the supervisor and has
  no driver handle; it reaches µShield through the normal client boundary.

These are separate consumers of the neutral engine: they supply their own
policies, presets, images, OS personalities and interfaces.

In the end, the machinery disappears behind one result: you get your machine
back, and with it the access it was always promised to give you.

---

## How µShield works

Under the hood, µShield is a **policy-enforced synthetic task runtime**. It runs
guest code directly on the CPU inside a box, and lets an operator open specific
host resources to that box with explicit, live rules. At the enforcement
boundary, two parts cooperate: a small host kernel driver that enforces hardware
page permissions and stops a task on hardware events, and a Ring 3 policy
engine identified by executable path that decides what each guest
operation is allowed to do before a host side effect happens. The driver
validates every request against its own records and trusts nobody, not even the
userspace µShield process; the path only selects the message endpoint.

It is not a container runtime, not a VM hypervisor, not a syscall
reimplementation and not a ptrace wrapper. There is no guest kernel boot, no
vCPU, no VMCS, no vmexit and no virtual device model. Instead:

- A **box** is one runtime and one isolation scope. It owns its tasks, memory
  maps, views and policy. Boxes can nest: an inner box is a scope inside an
  outer box on the same host execution plane. Nesting does not install a
  second µShield inside the outer box and does not add a hypervisor. There are
  no two control planes to connect; nesting is a scope relation in the single
  policy engine, and the enclosing box is an outer bound on what the inner box
  can be granted. Processes inside see only their own box. A box starts as an
  empty universe: no host files, devices, network or kernel services are
  present, and an unlisted operation is denied.
- A **synthetic task** is an execution context owned by µShield, not a host
  process. It has an image, a memory map, a register file, a guest state table
  and a policy view. The host sees the global OS-personality execution, not one
  host process per task.
- An **OS personality** gives a task the view it expects: Linux first, with
  Windows and native personalities as separate layers. It owns guest state
  such as processes, threads, descriptors or handles, mounts, environment and
  synthetic kernel state. Its logic is synthetic-OS-specific and
  cross-platform; the adjacent OS runtime layer implements host-OS and
  kernel-version-dependent high-level functions such as page mapping.
- A **synthetic kernel** is a Ring 3 kernel ABI environment with a synthetic
  kernel identity, not host ring 0. Real kernel code runs inside it unmodified:
  a Linux kernel module loads as-is into a Linux synthetic kernel, and a
  Windows driver as-is into a Windows synthetic kernel. The module sees and
  controls its box; with explicit policy grants it can reach the entire box or
  even the entire host as if running outside, through the policy-gated backend.
  An empty box denies host access, and only the supervisor, which is
  root-equivalent, installs the delegation capability. The code still runs at
  CPL3 and never gets direct host ring 0.
- The **policy engine** is a Ring 3 driver peer identified by executable path,
  not by a token. It owns boxes, groups, shares, rules, discovery
  views, evaluation and `HOOK`/`EMULATE` handlers. It runs as host Ring 3 C
  code, not in the kernel, and the handlers are user-written C callbacks
  registered live, not just µShield's own userspace code. The driver never
  trusts the name µShield: the path is owned by the ushield user and writable
  only by that user, root can change it, and every decision is still checked
  against the driver's own capability and object records. It decides both
  **use** (the operation) and **discovery** (what listings and metadata report),
  so hiding a host object is not undone by a lookup that still sees it. It
  cannot install or change a delegation capability. Handler calls go over
  Ring 3 IPC to the live
  registering process, or through the callback agent to the dedicated worker
  for copied code.
- A **callback agent** is one least-privilege host Ring 3 service, not a
  per-user process. Its identity is its executable path, checked by the driver,
  not a userspace claim. It forks one dedicated worker for each retained
  callback and has no user credentials, driver handle, policy authority or
  µShield delegation. The driver records the callback hash and full credential
  snapshot, verifies the code already in that fresh worker, seals its pages,
  queues the credentials and grants the agent a kill-only permission for that
  worker. The agent can only
  start, invoke and directly terminate it. Live callbacks stay in the
  registering process.
- A **rule** chooses `ALLOW`, `DENY`, `KILL`, `HOOK`, `EMULATE` or `LOG` for a
  resource. Rules can be scoped to the supervisor, a group, a task or a box.
  Groups are policy overrides spanning boxes and tasks; shares are explicit
  grants on one concrete resource to one box or one task. Rules and views are
  live: a change creates a generation and invalidates stale cached decisions.
- A **host backend** is mechanism only: page permissions, address spaces, TLB
  synchronization, traps, faults, user writes, timer, debug state, context
  switching and privileged host operations. It carries no OS personality and
  evaluates no policy. It talks directly to the policy engine: events, faults
  and writes go up, while decisions, generations and privileged host
  operations go down.
- An **optional translator** is pure and stateless across calls. When guest
  and host OS differ, it maps each guest operation through a handler function
  to zero, one or many neutral operations. It has no driver handle, no raw
  syscall path and no host authority of its own.

The important inversion is that a program does not begin with all of the host
and then lose privileges. It begins with nothing and receives
exactly the objects, operations and discoveries the policy opens. Once a rule
opens something, native passthrough is a normal outcome: an allowed GPU, raw
device or host kernel service can run at full hardware speed, with full use and
discovery. Another rule can hide it, deny it, observe it, replace it or
present a different driver. Allowed passthrough, DMA and host-kernel execution
are not exceptions to the model; they are decisions inside it.

The layer boundary is deliberate. A policy rule should not need to know
whether a guest is Linux or Windows. A translator should not be able to make a
host call. A kernel driver should not carry policy or parse an executable. An
OS personality should not be able to open a host object directly. Keeping
those jobs apart is what lets the same engine cover a narrow sandbox, a
transparent host mirror and future cross-OS execution without changing the
kernel mechanism.

**Current status.** The repository is working toward this target, not there
yet. The current module stores policy, evaluates control `ioctl`s and carries
the host-PID `SEAL` workload; `ushield-run` uses namespaces. The memory
firewall, event-driven execution path, synthetic task path and Ring 3 policy
engine split are still in progress. The Development Log records the exact
state. Until the firewall and event-driven enforcement land, µShield is not a
security boundary and the hardened default below is a design commitment, not a
current guarantee.

---

## Architecture

```text
  ┌────────────────────┐  ┌───────────────────┐     ┌───────────────────────────────────────┐
  │ synthetic user     │  │ synthetic kernel  │     │ supervisor (root role)                │
  │ space (Ring 3)     │  │ space (Ring 0)    │     │ ordinary user; no special trust       │
  │ guest code         │  │ Ring 3 kernel ABI │     │ all requests via /dev/ushield         │
  │ image and memory   │  │ modules, drivers  │     │ kernel replies with info/telemetry    │
  │ registers, threads │  │ box-local state   │     │ driver inspects and records all       │
  └────────────────────┘  └───────────────────┘     └───────────────────────────────────────┘
            ▲                       ▲                                                    ▲
            │       OS calls        │                                                    │
            ▼                       ▼                                                    │
  ┌──────────────────────────────────────────┐      ┌─────────────────────────────────┐  │
  │ OS personality (cross-platform logic)    │      │ OS runtime layer (OS-dependent) │  │
  │ synthetic OS semantics and guest state   │◄────►│ high-level functions it exposes │  │
  │ image, ABI, views, waits, threads        │      │ map pages, context, traps       │  │
  │ calls OS runtime for host-OS mechanics   │      │ OS/kernel-version specific      │  │
  └──────────────────────────────────────────┘      └─────────────────────────────────┘  │
                       ▲ same-OS       ▲ cross-OS                                        │
                       │               └──┐                                              │
                       │                  ▼                                              │
                       │           ┌────────────────────────────────────────┐            │
                       │           │ cross-OS pure, stateless translator    │            │
                       │           │ pure and stateless per-call mapping    │            │
                       │           │ guest ops to neutral operations        │            │
                       │           │ same-OS bypasses it; cross-OS only     │            │
                       │           └──────┬─────────────────────────────────┘            │
                       │                  │                                              │
                       │                  │                                              │
                       ▼ neutral ops      ▼ neutral ops                                  │
  ┌──────────────────────────────────────────┐      ┌─────────────────────────────────┐  │
  │ policy engine and scheduler core         │      │ callback agent + workers        │  │
  │ resolver, rules, groups, shares,         │      │ one agent; worker per callback  │  │
  │ discovery views, handlers, audit         │◄────►│ driver installs code + creds    │  │
  │ policy transport: zero-copy kernel I/O   │      │ seals image; agent invokes      │  │
  │ scheduler: weights, slices, accounting   │      │ stops directly, passes args     │  │
  │ all policy decisions and handler IPC     │      │ no user creds, no driver handle │  │
  └──────────────────────────────────────────┘      └─────────────────────────────────┘  │
                       ▲  faults, writes, traps, events, requests                        │
                       │  decisions, generations, capability-scoped requests,            │
  USERSPACE   (Ring 3) │  privileged host operations                                     │
  ══════ /dev/ushield ═╪═════════════════════════════════════════════════════════════════╪═══
  KERNELSPACE (Ring 0) ▼                                                                 ▼
  ┌─────────────────────────────────────────────────────────────────────────────────────────┐
  │ host backend driver: page permissions, TLB, traps, faults, writes, timer,               │
  │ context, debug state, role identity, capability records, independent request list,      │
  │ checks path; one connection; inspects every request; talks to the policy engine;        │
  │ performs only Ring 0 operations and returns completion or error status                  │
  └─────────────────────────────────────────────────────────────────────────────────────────┘
  ┌─────────────────────────────────────────────────────────────────────────────────────────┐
  │ host kernel and CPU                                                                     │
  └─────────────────────────────────────────────────────────────────────────────────────────┘
```

The top of this stack describes the finished architecture. The current tree is
still transitional: `ushield.ko` stores policy, `SEAL` carries a host PID and
`ushield-run` uses namespaces. The development log at the bottom records what
actually works today.

The supervisor is the host root under another name. A non-root process becomes
supervisor only through explicit policy, currently a password and later a
pinned identity; host root receives the role for free and without
authentication, for one reason only: so root cannot lock itself out of its own
system. It still has no bypass: every user, supervisor or not, comes in through
`/dev/ushield`, and the driver inspects every request. Box creation and
supervisor authentication are requests to the driver, which keeps its own
independent list before the policy engine is updated, so the supervisor reaches
the policy engine indirectly through that enforcement path. The supervisor
channel is bidirectional: requests go down through `/dev/ushield`, and the
driver returns status, telemetry and audit events back to the supervisor.

The driver identifies the policy engine by its executable path, not by a
token. The path is owned by the ushield user and writable only by that user;
root can change it, which is the deliberate recovery door. Exactly one
policy-engine connection is accepted. No instance list, PID selection or
stored token is exposed. If an impostor connects first it can only block the
endpoint: it gains no authority, and root can evict it and treat the connection
as an IOC. The path only selects the message endpoint; the kernel module trusts
nobody, not even the ushield process, and every request is still checked
against the driver's own records. The policy
engine may route decisions and compiled state but cannot install, widen or
revoke a delegation capability, alter a callback submission or choose
credentials. A missing connection fails closed. Host root can always replace
the trusted path or the callback-agent identity, or patch the module itself.
That is the deliberate root-recovery door and the one exception to µShield's
otherwise zero-trust posture across every component.

The OS personality contains cross-platform synthetic-OS logic. Beside it sits
the OS-dependent runtime layer, which exposes high-level functions such as page
mapping, with implementations that vary by host OS and kernel version. In the
operation flow the policy engine sits below the optional translator and talks
directly to the host backend driver.
Everything policy-related lives in the policy engine: resolution, discovery,
handlers and audit. The policy engine calls C handlers over Ring 3 IPC: live
handlers in the registering process, copied handlers through the callback agent
to a dedicated per-callback worker. The driver records the user's original code
submission hash and credential snapshot, verifies the child code, seals the
worker pages and queues credentials on a one-shot launch, and gives the agent
only invocation control plus a worker-bound
kill-only permission. The agent can invoke the worker, read the result and
force-terminate that specific worker directly; no driver round trip is needed
to stop it. The agent has no user credentials, µShield delegation or driver
handle and cannot signal any other process. The driver is not in the
per-invocation callback path. The callback agent has one reverse request: it
asks the policy engine to have the kernel take a fresh child and install the
submitting user's credentials. The host backend driver reports faults, writes,
traps, events, timer pulses and requests directly to the single policy-engine
connection and receives decisions, generations, requests against existing
capability records and privileged host operations directly from it.

**Zero trust, with one deliberate exception.** Zero trust is applied across the
whole project: the policy engine, callback agent, workers, translator, OS
personality and every client are never trusted by name, path or claim, and
every request is checked against the driver's own records. Even the kernel
module does not trust the userspace µShield process; the path only selects the
message endpoint. The single exception is root and supervisor, which are the
same authority on the host. Root gets that authority for free and without
authentication only so it cannot lock itself out; any non-root process must be
granted it through policy. This exception is a deliberate design choice.

### 1. OS personality

The OS personality defines what the guest sees. It loads ELF first and PE
later, owns guest process and thread state, normalizes the guest ABI, builds
synthetic views such as `/proc`, mounts, environment or a registry, and
carries the box's synthetic kernel. Guest state stays here. It is a global
execution layer: every box runs inside the same personality, and tasks from
different boxes share one global schedule.

It is one host process and owns the real host handles for the objects it
serves. Synthetic tasks are contexts inside that process, not host tasks. Each
task has a guest handle table; a guest handle may map one-to-one to a host
handle or be synthesized. Acquisition and mapping are programmatic and may be
supplied by a callback: the engine can ask what a resource is and what it
should be named, and get an ordinary C answer. Once mapped, the personality
performs the host operation on the real object; the host kernel does the work.
No namespace is required for this object model. On Windows the same shape uses
real Windows handles and the Windows object manager.

The personality logic is cross-platform and does not decide policy or hold a
host driver handle. The adjacent OS runtime layer implements OS-specific and
kernel-version-specific high-level functions such as page mapping behind it.

See [docs/tasks.md](docs/tasks.md).

### 2. Host-edge translator

A synthetic guest kernel implements the guest's own ABI inside the box. The
translator is not that kernel and does not reimplement guest-internal
semantics. It handles only operations that cross the host boundary and need a
different shape on the other side, such as a Windows guest touching a Linux
host file, device or handle. It is a pure per-call mapping with one dispatch
slot per host-facing operation; it keeps no state between calls and has no raw
syscall path.

Guest-internal calls such as process and thread creation, waits, object
handles, registry views and synthetic device state belong to the synthetic
guest kernel and OS personality. This is why µShield still needs a real Ring 3
synthetic kernel, but not a VM or a second full kernel stack: the kernel is
ABI-shaped, box-local and policy-mediated.

The concrete translator units are `windows-linux`, `linux-windows` and the
other `OS-A-OS-B` pairs. Each unit is a stateless dispatch module. It sees the
box rootfs and the policy-gated host interface, and it performs the underlying
host operation through that interface on the real object. It owns no
scheduler, memory manager, VFS or network stack, so it is not a second kernel.
Where a concept exists on one side but not the other, the unit stores the extra
information as hidden sidecar data in the `.box` and reads it only when that
resource is used. Where
a host object has no equivalent, it synthesizes the missing view; it does not
invent a second kernel.

Same-OS execution has no translator: Linux-on-Linux and Windows-on-Windows go
directly from personality to neutral operation.

See [docs/translation.md](docs/translation.md).

### 3. Policy engine

The Ring 3 policy engine owns boxes, groups, principals, ACLs, rules, shares,
presets, discovery views, `HOOK` and `EMULATE` handlers and audit. It resolves
use and discovery separately and decides before any host side effect. It
compiles only the hot enforcement state and generation identifiers for the
driver, and it can only select among capabilities the driver already records;
it cannot install, widen or revoke a delegation capability. That is a separate
supervisor-authenticated control operation.

Inside the policy engine, a minimal policy transport owns the kernel interface.
It moves zero-copy requests and replies between the driver and the core,
handles the shared ring, notification and serialization, and is the only part
that knows Linux ioctl or Windows driver details. The core above it is pure
cross-platform policy logic and sees neutral events, not host transport
messages. Replacing the host means replacing that transport, not the engine.

Resource identity is programmatic. The engine can resolve a guest name to a
real host file, a socket, a port, a synthesized file or a callback answer. A
handler can decide what a resource is and what it should be named. That is the
same callback mechanism that makes fuzzing and custom wiring easy later.

Handlers are ordinary C functions supplied by the operator or a task. A live
handler stays in the process that registered it; a copied handler is a
self-contained image the user submitted to the driver, executed in its own
driver-sealed worker process forked by the one callback agent. The driver
verifies the child code hash and seals the code pages, queues a full snapshot
of the submitting user's credentials on a one-shot launch and grants the agent
a kill-only permission
bound to that worker; the agent can invoke it, read the result and terminate it
directly, and never receives those credentials itself. Handler calls go over
Ring 3 IPC to the live process, or through the callback agent to the worker.
Neither the handler nor the agent has µShield delegation, a driver handle or
policy state. Everything policy related lives in the policy engine.

See [docs/policy.md](docs/policy.md),
[docs/callback-agent.md](docs/callback-agent.md) and
[docs/host-backend.md](docs/host-backend.md).

### 4. Host backend

The Linux kernel module or Windows driver is mechanism only. It creates and
switches address spaces, programs page permissions, synchronizes TLB state,
handles traps, faults, user writes and timer notifications, saves host-owned
debug state and performs the privileged host operations against concrete
capabilities. It does not parse images, evaluate policy, own groups or shares,
or carry an OS personality.

The driver is not a VFS, an object broker or a handle-injection layer. The OS
personality owns the real host handles and performs ordinary host calls on them
after policy. The driver traps, enforces page permissions, caches policy and
delivers timer and events; it performs only the privileged operations that need
Ring 0.

It talks directly to the policy engine. Faults, user writes, traps, events and
requests go up; decisions, generations, requests against existing capability
records and privileged host operations go down. It keeps its own independent
record of box, task, operation, object, rights, size, policy generation and
expiry, built by inspecting every request before the policy engine is updated.
A policy allow is necessary but never sufficient on its own. Stale, missing or
revoked state fails closed.

The driver also emits the periodic timer pulse. It does not only report one-off
events: the asynchronous timer pulse and the synchronous events are continued
into the OS personality, which is the global execution layer for all boxes.
Tasks from every box sit in a global runnable list, or in per-box arrays that
feed one global schedule, and the personality runs them on a single host thread
by saving and restoring context in pure Ring 3. The timer is what gives
parallelism and bounds every task; no task runs forever. The schedule and the
time each box or task receives are globally readable and writable, so behavior
can be tuned per task or per box. The first target is deliberately
single-threaded: push that path to its limit and measure it. If it is too slow,
a later version can give each box a real host thread, but that is an
optimization, not the starting design.

See [docs/host-backend.md](docs/host-backend.md).

### 5. Synthetic guest kernel

The synthetic guest kernel is a Ring 3 kernel ABI environment with a synthetic
kernel identity. Real kernel code runs inside it unmodified: a Linux kernel
module loads as-is into a Linux synthetic kernel, and a Windows driver as-is
into a Windows synthetic kernel. It executes at CPL3; privileged and
host-facing calls fault or enter the synthetic interface, where policy decides.

With box grants the module can manage its box, tasks, memory and synthetic
devices. With explicit host grants it can reach the entire host as if running
outside, including devices, raw mappings and host kernel services, through the
policy-gated backend. The default is no host grant, and only the supervisor,
which is root-equivalent, installs a delegation capability. Cross-OS modules
and drivers keep their own ABI through the OS personality and optional
translator; host access remains policy-mediated and can be as broad or narrow
as the policy grants.

See [docs/synthetic-kernel.md](docs/synthetic-kernel.md).

### Fast path and slow path

The fast path is the common case. The driver traps a syscall or event and
checks the task's cached policy state. Memory is already protected by page
permissions, so an allowed access never enters the policy engine. For an
object, the personality maps the guest handle to the real host handle and
performs the host call; the host kernel does the read, write, send, recv, ioctl
or mmap. No policy-engine round trip, no callback and no translator are on that
path.

The slow path is any case where the cached answer is not enough: an unknown or
changed resource, a `HOOK` or `EMULATE` handler, a synthetic object, a discovery
answer, a cross-OS concept with no native equivalent, or an operation that
policy must decide now. The driver sends the event through the minimal policy
transport, the core resolves it and optionally calls a handler or translation
unit, and the result goes back. Emulation is not slow because the
implementation is poor. It is slow because emulation is the work. µShield lets
you trade native execution for exact control over what is emulated, where, when
and how.

Cross-OS uses the same shape. When the host has a real equivalent, the
translation unit maps the call to the host operation on a real handle and the
host kernel does the work. When it does not, the unit synthesizes the view or
consults sidecar data; that is the slow path, and it is the price of
compatibility. Same-OS has no translator, so it has the smallest slow path.

### Where the speed lands

No product is faster in every dimension. µShield's fast path is close to
native and generally faster than gVisor or ptrace, but a plain container's
allowed syscall path is already native, so µShield is not faster than Docker
there; it adds the trap and cache and buys per-resource policy, discovery and
cross-OS execution. VMs trade a hypervisor, guest kernel, device model and full
RAM state for hardware isolation; µShield has a much smaller TCB and can run
tasks without a guest OS boot, but it is not a hardware VM. gVisor reimplements
the syscall ABI and services every syscall through its intercept layer; µShield
delegates allowed operations to the host kernel, so its fast path is closer to
native, while gVisor may cover more syscalls with less host dependence.
Firecracker is a VMM, not a userspace kernel. The slow path is intentionally
slower: it is where emulation and exact control live.

---

## Policy and the default box

A **box** is one runtime and one isolation scope. It owns its tasks, memory
maps, policy and per-box schedule arrays. Boxes can nest: an inner box is a nested scope
inside an outer box on the same host execution plane. It is not a second µShield
installation and does not bring a hypervisor. The outer box's policy is an outer
bound on what the inner box can be granted, and the inner box can narrow it
further. Nesting is a scope relation in the one policy engine, not a link
between two runtimes or control planes; processes inside see only their own
box, and the policy engine resolves the enclosing scopes. A **group** is a
policy override scope that can span whole boxes and individual tasks; it has no
runtime and no memory.

### What a box starts with

| Concept | Role |
| :--- | :--- |
| **Default box** | Empty universe and deny baseline. No host resources, visibility or access without an explicit rule or preset. |
| **Preset** | A packaged set of layers and rules. `empty` is the base; `minimal`, `clone`, `transparent`, `host` and kernel-module presets add explicit views and grants. |
| **Delta layer** | An ordered list of `add`, `sub` or `mut` operations shaping the box environment. Layers fold in order; the fold is data, not a runtime. |
| **Box** | One runtime and one scope. It carries its layers, owner, permission mask, rules, ACLs and tasks, and can contain nested boxes. |
| **Group** | A policy override spanning boxes and individual tasks. Its rules override member process and box rules; supervisor rules remain above it. |
| **Synthetic task** | A µShield execution context: image, memory map, register state, guest state table and policy. The host sees the global OS-personality execution, not the task. |
| **Rule** | A decision on a set of resources with a use action and a discovery action. Actions are `ALLOW`, `DENY`, `KILL`, `HOOK`, `EMULATE` and `LOG`. |
| **Share** | An explicit grant of discovery and/or access on a concrete resource to one box or one task. |
| **Event** | A timestamped audit or lifecycle record, read from the telemetry ring. |

Rule resolution runs most-authoritative-first, from the Supervisor's ceiling
down to the baseline:

1. supervisor rules;
2. group rules for each group containing the task or its box;
3. process rules;
4. box rules;
5. the baseline for an unlisted resource.

Read upward, policy is inherited from baseline through box, process and group
scopes to the Supervisor's ceiling. Inheritance is not an opt-out: supervisor
rules are applied at every decision, so a box with a deny-all baseline cannot
suppress a specific supervisor baseline that applies to it. The box and process
scopes add their own rules, but the supervisor ceiling still wins.

New boxes have a deny baseline. A preset such as a transparent host mirror
sets an allow baseline and adds the matching host view; that is an explicit
choice, not the engine default. The policy engine is neutral about what the
rules say, and uncompromising about whether they hold.

### Use and discovery

Every resource has two axes:

- **use**: the operation itself, such as open, read, map, connect or run;
- **discovery**: what observations report, such as `stat`, directory listings,
  `/proc`, `mountinfo` or device enumeration.

A rule answers both. Exposing a host directory shares both its use and its
visible path. Hiding a path denies use and makes discovery return `ENOENT`.
Exposing a GPU can report and use the real device natively; hiding it removes
both. A box that grants use but leaves discovery truthful leaks the host; a box
that hides use but not discovery is still probeable.

### Principals, ACLs and sharing

There is one **Supervisor**, which is the host root under another name, with
full read, write and configure authority and a global policy. Root receives the
role for free so it cannot lock itself out; a non-root process receives it only
through policy, currently a password. An **Owner** has full authority over what
it created. Any principal may create a box or run a task if the supervisor's
rules allow it. ACLs are per-principal and bit-level, with `OBSERVER`, `OPERATOR`
and `ADMIN` presets.

A share grants discovery and/or access on one concrete resource to one box or
one task. It can connect box to box, task to task, task to box, task to host or
box to host. A grant to one task never widens to its siblings or to the rest
of its box. Mutual sharing requires a grant in each direction.

The kernel UAPI still accepts an optional non-root supervisor password: only a
salted PBKDF2-HMAC-SHA256 hash is stored, never the plaintext. The old HTTP
client that used to set it moved out with the separate HTTP project, so this
tree does not ship a password-setting CLI. Root is always a valid supervisor
because supervisor and root are the same authority; that free path exists only
so root cannot lock itself out. A non-root process needs the password today and
a pinned identity later.

### Live policy and generations

Rules, groups, shares and presets are editable live. A change creates a new
policy generation. The engine recompiles only the hot enforcement state and
capability references that the driver needs. A task's cached state is keyed by
its generation and memberships. A stale entry, missing capability, growing
request or changed object fails closed.

`HOOK` is read-only observation: the Ring 3 handler sees the operation and the
host continues if it does not veto. `EMULATE` is read and write: the handler's
result is used and the host operation is skipped. Both run as ordinary Ring 3 C
code: a live handler inside the registering process, or a submitted image in
its own worker process forked by the one callback agent. Neither gets µShield
delegation or a driver handle. For a submitted callback, the driver records the
callback hash and full credentials, verifies the code in the fresh worker,
seals its pages, queues the credentials and grants a worker-bound kill
permission; the agent has no
user credentials and can only start, invoke and directly terminate that
worker, without another kernel round trip for termination. These are your own
C functions, registered as callbacks live, not fixed features compiled into
µShield. A handler can stay in the running process, or be submitted to the
driver as a self-contained image so it outlives the process. Examples:

```c
emulate(SYS_openat, my_open);   /* synthesize a filesystem result in Ring 3 */
hook(SYS_connect, log_conn);    /* observe an outbound connection, then resume */
```

The full policy model is in [docs/policy.md](docs/policy.md); callback image
and worker isolation are in
[docs/callback-agent.md](docs/callback-agent.md). Open design questions are
tracked in [docs/open-questions.md](docs/open-questions.md).

---

## Tasks and OS personalities

A task is not a host process. It has an image, a memory map, a register file,
a guest state table and a policy view. Its lifecycle is owned by the runtime:
start, pause, clone, dump and kill need no host signal or ptrace. A global
OS-personality loop enters a task by restoring its context and jumping to its
instruction pointer. The CPU then executes the mapped image directly until a
hardware event returns control. The first design runs that loop on one host
thread; a future version may give each box its own host thread.

A task lives inside the personality's host process. Its guest handle table maps
guest handles to real host handles or to synthesized objects. A handle does not
have to be one-to-one with a host fd: `/dev/remote` can be a socket, a file can
be a port, and the mapping can be an ordinary C callback. The personality
performs the host operation on the real object after policy; the host kernel
does the work. This is what makes custom resource wiring and fuzzing easy
without a second kernel.

A box is the natural sharing unit: one folded policy table, one loaded image
per image object, shared code pages, copy-on-write private data and box-level
memoized views. Whether tasks share one address space or get private page
tables is an open question tied to page permissions, debug slots and TLB cost.

The first milestone is a static x86-64 ELF. Dynamic images, JIT code and
self-modifying code need a defined page-permission and hook-update rule. The
current `SEAL` plus host-PID carrier remains a compatibility and development
path, not the target.

The scheduler core owns runnable tasks, weights, slices, accounting and shares.
The OS personality maps guest scheduling semantics onto neutral weights. The
host timer hook only records that a task is due; the OS personality switches at
a safe point. See [docs/scheduling.md](docs/scheduling.md).

---

## Box bundles and state

A `.box` is the self-contained on-disk form of one box. It is directory-first,
with `box/` for the guest-visible rootfs, `internal/` for hidden metadata and
compatibility sidecars, and `state/` for an optional snapshot. Everything the
box needs is inside; a packed archive is the same tree in one file, not a
transport-only container.

A base `.box` can run read-only with a RAM delta. The delta is not written back
automatically; an explicit dump writes it into `state/` or a new `.box`. A
snapshot can capture only the environment or the full live memory of the box.
It records live pages, not a fixed raw RAM reservation, so it is often much
smaller than a VM RAM dump, though a process that touched a lot of memory can
still produce a large snapshot.

See [docs/boxes.md](docs/boxes.md).

## Cross-OS and WSL

| Guest | Host | Personality | Translator unit | Host backend |
| :--- | :--- | :--- | :--- | :--- |
| Linux | Linux | Linux | none | Linux |
| Windows | Windows | Windows | none | Windows |
| Windows | Linux | Windows | `windows-linux` | Linux |
| Linux | Windows | Linux | `linux-windows` | Windows, later |

Each non-native row is a stateless translation unit named by direction, such
as `windows-linux` or `linux-windows`. The unit maps host-facing calls and
stores missing compatibility data as hidden sidecars in the `.box`.

Windows-on-Windows is the native Windows path. Windows-on-Linux is the first
cross-OS target. Linux-on-Windows needs the Windows backend plus a separate
Linux-to-NT direction. Same-architecture x86-64 comes first; an ARM64 backend
uses the same model, and cross-architecture execution needs a separate
emulator.

WSL is not the translator or the backend. WSL1 is a closed Windows kernel
subsystem with no reusable user-space translation API; Microsoft declined to
release it as reference source in
[WSL issue 12978](https://github.com/microsoft/WSL/issues/12978). WSL2 is a real
Linux kernel in a Hyper-V VM. A separate VM compatibility mode can exist later,
but it is outside the synthetic execution core and introduces a hypervisor into
the path. Sources and details are in
[docs/architecture.md](docs/architecture.md) and
[docs/translation.md](docs/translation.md).

---

## Runtime capabilities

Everything below is exposed live from Ring 3. The current tree still keeps
some of this in the kernel module; the target separates the Ring 3 policy
engine from the minimal enforcement driver.

### Native objects and handles

Allowed resources are real host handles owned by the personality. A guest
handle may map to a host handle or to a synthesized object, and the mapping can
be a callback. After acquisition, ordinary read, write, send, recv, ioctl and
mmap run on the real object through the host kernel.

### Live hooks and emulation

`HOOK` and `EMULATE` are handlers per neutral resource. A handler receives the
operation, its arguments and the task identity, can inspect or synthesize a
reply in C and returns a decision the host path applies. `HOOK` lets
the native operation continue; `EMULATE` skips the host operation and returns
the handler's result. The policy engine calls the handler over Ring 3 IPC:
directly to the registering process for live code, or to the callback agent,
which relays to the dedicated worker for copied code. Handlers never run inside
the policy engine or the host driver. A live handler stays in its process; a
submitted callback runs in its own worker, forked by the one callback agent
with the kernel-verified code and credential snapshot, sealed against later
modification. The driver also grants a kill-only
permission bound to that worker, so the agent can invoke it, read the result
and force-terminate it directly without another kernel round trip. The agent
has no user credentials and cannot signal any other process. With no cached
answer, the path is driver to policy engine, policy engine to the live endpoint
or agent and worker, result back to the policy engine, and then one decision
back to the driver. The kernel neither calls nor executes callbacks, and cached
allow, deny and kill decisions never pay for one.

### Live policy and resource wiring

Rules, groups, shares and presets can change on a running box. A change
produces a new generation; hot enforcement state is updated and the driver
rejects stale state. Operators can begin with a narrow set of grants, observe
use and discovery, then open or close a specific resource without restarting
the workload. A deny rule can return an explicit error or kill the task.

### Native speed and hardware control

Allowed code and allowed memory run at the CPU's own speed. The MMU performs
the permission check every process already pays for. The host backend driver
adds work only at hardware events: syscalls, faults, breakpoints, privilege
faults, single-step traps and timer pulses. An operator can narrow mediation
to selected resources or place an instruction under a hardware breakpoint, at
a cost paid only on the paths they chose.

### Execution control

The runtime owns task lifecycle and scheduling. Tasks can be paused, resumed,
dumped, cloned and killed without a host `ptrace` attachment. The runnable
table, shares, weights and counters are readable and writable live so tools can
inspect or steer execution time. A task switch stays in the OS personality.

### Telemetry

The current tree maps a lock-free `mmap` ring buffer from `/dev/ushield`.
Consumers read timestamped events for lifecycle transitions, rule hits,
denials and hooks without one syscall per event. The target moves the audit
source to the Ring 3 policy engine while keeping a zero-copy stream for
consumers.

### Why live control matters

A policy plane should not require rebuilding an image, reloading a module or
restarting a workload to change a decision. Live updates, hook handlers and
telemetry make the same mechanism usable for sandboxes, deterministic fault
injection, debugging and fuzzing. Products such as `uvm`, `udocker`, `udb` and
`ufuzz` are consumers that supply their own policies, presets, images and
personalities; µShield stays the neutral engine.

---

## Using It

The current tree is a transitional implementation. Its UAPI and control paths
still reflect the older in-kernel policy layout; the target moves evaluation
to Ring 3 and leaves mechanism in the driver. Build and test it with:

```bash
sudo apt-get install -y build-essential dwarves "linux-headers-$(uname -r)"

make all                 # launcher + policy engine + callback agent + personality + box + translator + runtime + module + tests
sudo tests/run_smoke.sh  # build, load, end-to-end smoke test, unload
```

### Run the policy engine

The userspace policy engine registers the single engine connection, receives
kernel signals and opaque commands, compiles rules into the kernel cache and
replies only to the exact submitting task.

```sh
sudo insmod kernel/ushield.ko
./policy/ushield-policy &
./policy/ushield-policy-ctl ping
./policy/ushield-policy-ctl stats
./policy/ushield-policy-ctl rule deny box 0 0 1 2 0 4 1
./callback/ushield-callback-agent &
./personality/ushield-personality &
```

### Run a program in the current box runtime

`ushield-run` currently builds a box from Linux namespaces and seals the host
process when `ushield.ko` is loaded. It starts from an empty environment base;
`--base` selects an explicit preset that adds views and grants. It works
unprivileged with user namespaces or as root. The target synthetic-task path
replaces the namespace carrier; until it lands, this is not a complete
security boundary.

```sh
# empty base: empty root and no host resources
ushield-run -- /bin/true

# minimal preset: read-only /usr /lib /lib64 /bin /sbin /etc plus /dev and /proc
ushield-run --base minimal -- /bin/echo "hello from the box"

# clone preset: a mediated 1:1 host mirror, read-only
ushield-run --base clone -- /bin/sh

# host preset: explicit transparent 1:1 host mirror
ushield-run --base host -- /bin/sh

# grant one host directory read-write, add an environment value, mask /etc
ushield-run --base minimal -b /srv/data:/data:rw -e APP=prod -k /etc -- /opt/app

# isolate networking instead of sharing the host's
ushield-run --base minimal --net none -- /bin/ping -c1 127.0.0.1
```

The current control UAPI uses `ioctl` on `/dev/ushield` and a shared `mmap`
telemetry ring. All structures and command macros are in
[include/ushield_uapi.h](include/ushield_uapi.h). It still exposes supervisor
registration, box lifecycle, delta layers, target registration, resource
patches, ACLs and telemetry; the in-kernel policy table and host
`SEAL` carrier are transitional and will be split into the Ring 3 policy engine
plus synthetic task runtime. For the current API surface, read the header and
the smoke test.

### Supervisor password

The kernel UAPI still accepts an optional non-root supervisor password. Only a
salted PBKDF2-HMAC-SHA256 hash (100,000 rounds) is stored in a root-only file
(`/etc/ushield/ushield.conf`, mode `0600`); the plaintext is never written and
comparison is constant-time. The old HTTP client that set it moved out, so a
dedicated supervisor client is still to come.

Root is always a valid supervisor and the recovery path, because supervisor
and root are the same authority; that free path exists only so root cannot lock
itself out. By default only root may rotate the password; a supervisor can grant
`PASSWD` to another principal through the supervisor-role ACL.

Or build manually:

```bash
make launcher
make kernel
sudo insmod kernel/ushield.ko
./dist/ushield_smoke
sudo rmmod ushield
```

The scoped VM setup may allow only specific `insmod` and `rmmod` paths; see
the repository AGENTS.md for the exact privileged commands on this machine.

---

## Development Log

### Current Stance

| Area | State |
| :--- | :--- |
| `ushield.ko` builds (`modpost` + BTF) and loads; `/dev/ushield` | working |
| Control `ioctl`s, target registry, delta layers, resource patches | working, transitional |
| Layer runtime (`ushield_apply`): one op shape, add/sub/mut fold, presets | working |
| Lock-free telemetry ring (`mmap`), decoded by tests | working |
| Box lifecycle (build/destroy/freeze/thaw/dump) and permission checks | working |
| Userspace launcher (`ushield-run`): namespaces, preset layers, delta ops, exec | working, transitional |
| Kernel process sealing (`USHIELD_IOC_SEAL`) and per-process telemetry | working, transitional |
| Privilege framework, stable identities, per-principal ACLs | working |
| Supervisor creation rules and base rule resolver | working |
| Supervisor password (optional non-root auth) | kernel support; client moved out |
| Policy engine single connection (path + pid/start, root/self eviction) | working |
| Userspace policy engine (`ushield-policy`) registration, signals, commands and rule cache compile | working |
| Userspace callback agent (`ushield-callback-agent`) launch/stop bridge | working |
| OS personality signal consumer and task-table scheduler core | working |
| Box bundle tool (`ushield-box`): init, parse, validate, snapshot base | working |
| Translator base (`ushield-translator`): `windows-linux`, `linux-windows`, sidecars | base working |
| OS runtime layer base (`ushield-runtime`): Linux map/protect/unmap + hooks | base working |
| Opaque command queue (submit/recv/reply/result) | working |
| Delegation records and kernel-side match check | working |
| Compiled policy cache, generation invalidation and kernel check | working |
| Host timer pulse into telemetry | working; scheduler handoff planned |
| Architecture-neutral trap core + compile-time Linux x86-64 adapter | working; opt-in via `traps=1`, validated with a live syscall/page-fault run |
| Unified kernel-to-userspace signal queue | working |
| Timer signal delivery to the policy engine | working |
| Callback records, child-code hash verification, code-page sealing and credential task_work | working |
| x86-64 page permission programming (`PAGE_PROTECT`) | working |
| Policy groups (whole boxes and processes across boxes) | planned |
| Nested boxes (outer-scope containment, hidden enclosing scope) | planned |
| Box membership (legacy mixed sets; replaced by policy groups) | transitional |
| Groups, shares and closed-by-default baseline in the policy engine | planned |
| Ring 3 policy engine and minimal enforcement driver split | userspace engine loop working; full box/group/share model planned |
| Memory firewall and event-driven enforcement on the synthetic task path | skeleton |
| Minimal driver: page permissions, traps, timer, context, cached state | working for page permissions, traps, timer and cache; scheduler handoff pending |
| Synthetic task table, static x86-64 loader, global OS-personality loop | planned |
| Host object handles and guest-handle mapping | planned |
| `.box` self-contained bundles and snapshots | planned |
| Scheduler with weights, shares and timer preemption | planned |
| `HOOK` / `EMULATE` upcalls, callback agent/workers and handler runtime | skeleton |
| Synthetic kernel in Ring 3, unmodified kernel modules/drivers and supervisor-granted host delegation | planned |
| Optional translator and Windows backend | planned |
| Introspection (VMA/FD dump, atomic pause/resume) | planned |
| Network isolation / sharing | planned |
| Supervisor binary pinning (fs-verity / IMA) | planned |
| Policy/ACL persistence across unload/reboot | planned, low priority |
| HTTP API / Web UI | planned |

### Kernel module implementation log

- [x] Single policy-engine connection: executable path check, pid plus start
  time binding, one live endpoint, root or current-engine eviction.
- [x] Opaque command queue: submit, receive, reply and result bound to the
  exact submitting task; the kernel does not interpret the command payload.
- [x] Delegation records: only root or the authenticated supervisor can set or
  revoke one; the kernel validates the record and has a kernel-side match
  function for future enforcement.
- [x] Telemetry for policy-engine registration, eviction, command delivery and
  replies, and delegation changes.
- [x] Compiled policy cache with generation invalidation; an ALLOW requires a
  matching kernel-held delegation record at install and at check time.
- [x] Kernel policy check path: cache lookup plus delegation recheck, returning
  an action and a result.
- [x] Host timer pulse via hrtimer into the telemetry ring.
- [x] Architecture-neutral trap core: `core.h` carries only neutral events;
  `arch.h` binds a compile-time Linux x86-64 adapter.
- [x] Linux x86-64 trap adapter: `syscall_trace_enter`, `handle_mm_fault` and
  `do_error_trap` kprobes plus a die notifier for debug, breakpoint, GP, NMI
  and trap reports.
- [x] Syscall denies fail closed by invalidating the syscall frame; exception
  denies kill the offending task. The adapter is opt-in with `traps=1` and was
  loaded and exercised with a live `/bin/true` run.
- [x] One compact kernel-to-userspace signal packet for traps, timer and future
  scheduling events; no kernel task table is needed.
- [x] Policy-engine signal receive/info/flush and timer signals.
- [x] Callback records with an 8-byte code identifier, owner uid/gid, agent
  path, one-shot launch state and parent-path validation.
- [x] Callback launch reads the child code, verifies its SHA256 first 8 bytes,
  seals the code pages read-only/exec, and queues the owner credential snapshot
  as task_work that commits on the child's return to user mode.
- [x] x86-64 page-table permission programming for present base pages:
  `USHIELD_IOC_PAGE_PROTECT` sets/clears write and execute bits and flushes the
  TLB; huge and missing pages are rejected.
- [ ] Add emulation synthesis for non-syscall traps.
- [ ] Hand the signal/timer packet to the OS-personality Ring 3 scheduler.
- [ ] Huge-page splitting and non-present page permission programming beyond
  the base-page path.
- [x] Callback launch success path verified with a fresh child, code hash,
  page sealing, credential task_work, task-start query and callback-stop ioctl.
- [x] Userspace callback agent listens on a Unix socket, forks the fresh child,
  places the code, submits the launch command and bridges stop.
- [x] Policy engine signal socket relays kernel signals to the OS personality.
- [x] OS personality consumes the signal stream, keeps a task table and rotates
  the current task on timer pulses.
- [x] Box bundle base: directory-first `.box` layout, metadata, validation,
  sidecar paths and snapshot metadata.
- [x] Translator base: `windows-linux` and `linux-windows` stateless dispatch
  units with sidecar path resolution and explicit unimplemented dispatch.
- [x] Linux OS runtime layer base: page map/protect/unmap plus context and trap
  hook interfaces.
- [ ] Add the Windows driver for the same control plane.

**Target versus current runtime.** The target is a neutral, closed-by-default
policy engine with separate OS personality, optional translator, Ring 3 policy
engine, minimal host backend and synthetic task runtime. Today the module
stores policy, evaluates control `ioctl`s and carries the host-PID `SEAL`
workload; `ushield-run` uses namespaces and the layer runtime starts from an
empty environment base. The memory firewall, event-driven execution path and
synthetic task path are not complete yet.

**What the current module actually enforces.** Every control `ioctl` funnels
into one evaluator. It resolves the caller (never a caller-supplied actor) and
allows it if it is the supervisor, the object's owner, or holds the right
through the base mask or an ACL grant; otherwise it denies and records an
attention event. Creation is gated by supervisor policy. Ownership is a uid
principal; PID principals pin the process start time so a recycled PID cannot
inherit rights. ACLs are per-bit (`READ`, `WRITE`, `EXEC`, `FS`, `NET`, `ENV`,
`PROC`, `MGMT` plus `VIEW`, `CONFIGURE`, `START`, `STOP`, `PAUSE`, `DUMP`,
`DELETE`, `SHARE`) with `OBSERVER`, `OPERATOR` and `ADMIN` presets.

Until the firewall, event-driven enforcement and synthetic task isolation
land, µShield is not a security boundary and no such claim is made.

### Roadmap

- [x] **Phase 0** - project layout, Makefiles, QEMU/KVM dev VM.
- [x] **Phase 1** - LKM skeleton, `/dev/ushield`, char device.
- [x] **Phase 2** - canonical UAPI, supervisor registration.
- [x] **Phase 3** - zero-copy telemetry ring (`mmap`).
- [x] **Phase 4** - userspace launcher, target registry, delta layers, resource patches.
- [x] **Box membership** - named mixed sets for sharing and policy.
- [x] **Box lifecycle** - build, destroy, freeze, thaw, dump.
- [x] **Seal** - take a host process into a box; self-seal is `seal(me)`.
- [x] **Unified ACL** - one `USHIELD_IOC_ACL` writes every grant.
- [x] **Base rule resolution** - supervisor > process > box > supervisor baseline.
- [x] **Rule resource sets** - one rule carries a mixed set of targets.
- [x] **Box runtime (userspace)** - namespaces, preset layers, delta ops, exec, kernel sealing.
- [x] **Privilege framework** - one evaluator, stable identities, owners, ACLs, creation rules.
- [x] **Supervisor password** - optional non-root auth via PBKDF2-HMAC-SHA256.
- [ ] **Closed-by-default policy** - empty universe and deny baseline for new boxes; `empty`, `minimal`, `clone`, `transparent`, `host` and kernel-module are explicit presets.
- [ ] **Policy groups** - groups of whole boxes and tasks across boxes; group rules override member process and box rules.
- [ ] **Nested boxes** - inner boxes scoped inside outer boxes on the same execution plane; outer scope bounds inner grants; nesting is a scope relation in one policy engine, hidden from guest processes, with no second µShield install or hypervisor.
- [ ] **Sharing (`USHIELD_IOC_SHARE`)** - explicit discovery and access grants across boxes, tasks and host; a grant to one task does not widen its siblings.
- [ ] **Ring 3 policy engine** - boxes, groups, shares, evaluator, discovery, handlers and audit move out of the kernel module.
- [ ] **Minimal host backend** - Linux driver with page permissions, traps, timer, debug state, context switch, cached enforcement state and capability records only.
- [ ] **Synthetic task runtime** - task table, static x86-64 image loader, global OS-personality loop, context trampoline and direct native execution.
- [ ] **Scheduler** - indexed runnable table, weights, execution shares, timer-hook preemption, live readable account.
- [ ] **OS runtime layer** - OS-dependent high-level execution functions beside the cross-platform OS personality: page mapping, context and trap plumbing, implemented per OS and kernel version.
- [ ] **`HOOK` / `EMULATE`** - Ring 3 handlers in live processes or as self-contained images in per-callback workers forked by the one callback agent; the driver verifies the child code hash, seals the worker, queues the credential snapshot and grants a worker-bound kill permission so the agent can invoke, read results and terminate it directly.
- [ ] **Synthetic kernel** - Ring 3 kernel ABI and synthetic kernel identity that load real Linux kernel modules and Windows drivers unmodified, with box-local privileged operations, supervisor-granted host delegation and policy-controlled whole-host access.
- [ ] **Live generations** - fail-closed cache update, revocation and object validation between policy engine and driver.
- [ ] **Optional translator** - pure per-call Windows-to-neutral and later Linux-to-NT handlers; no WSL reuse.
- [ ] **Windows backend** - signed driver, Windows process and device model, per-build interception strategy.
- [ ] **Introspection** - VMA/FD dump and atomic pause/resume.
- [ ] **Network isolation** - per-box networking policy with explicit shares.
- [ ] **Fault-instruction handlers** - emulate only privileged instructions that fault for synthetic-kernel tasks.
- [ ] **Instruction tracing (opt-in)** - single-step a box or task and answer from the policy engine through the driver; fast path untouched.
- [ ] **Supervisor binary pinning** - fs-verity or IMA for a pinned non-root binary.
- [ ] **Host object handles** - the personality owns real host handles; guest handles map to host or synthesized objects, with callback resource resolution.
- [ ] **`.box` bundles** - directory-first self-contained box with rootfs, hidden metadata, policy layers and state; packed archive and RAM-delta snapshots.
- [ ] **Root supervisor takeover** - root should be able to take the role from a live non-root supervisor; behavior is not decided yet.
- [ ] **HTTP API / Web UI** - separate `ushield-http` project on top of the client boundary, not part of the engine.

### Layout

```text
include/ushield_uapi.h    shared ABI (self-contained, boundary-safe, transitional)
kernel/                   ushield.ko (main, box, process, event)
tools/                    ushield-run launcher and shared layer code
policy/                   ushield-policy engine and ushield-policy-ctl client
callback/                 ushield-callback-agent and ushield-callback-ctl
personality/              ushield-personality signal consumer and task table
box/                      ushield-box bundle init/parse/validate/snapshot tool
translator/               ushield-translator stateless translation-unit base
runtime/                  ushield-runtime Linux OS runtime-layer base
docs/architecture.md      layers, default box, cross-OS matrix, WSL decision, roadmap order
docs/policy.md            boxes, groups, rules, shares, use/discovery, generations
docs/tasks.md             synthetic tasks, OS personalities, box runtime, image sharing
docs/synthetic-kernel.md  Ring 3 kernel ABI, unmodified modules/drivers and host delegation
docs/execution.md         CPU execution, OS runtime layer, hardware limits, costs
docs/scheduling.md        neutral scheduler, timer preemption, context switch
docs/boxes.md             self-contained .box bundles, hidden metadata and snapshots
docs/host-backend.md      Linux/Windows driver, host access, capability boundary
docs/translation.md       optional pure translator, dispatch handlers, cross-OS semantics
docs/open-questions.md    unresolved design decisions
tests/ushield_smoke.c     end-to-end UAPI test
configs/ushield.conf      runtime config placeholder
examples/terminal.svg     terminal preview
```

### License & Authorship

Built by **[tralsesec](https://github.com/tralsesec)** under **[µSystems](https://github.com/u-systems)**. Kernel module: **GPL-2.0** · Userspace: **MIT**.
