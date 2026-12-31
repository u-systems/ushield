# Host backend and driver boundary

The host backend is the only layer that talks to the host kernel's privileged
mechanism and hardware. The OS personality makes ordinary host calls through
the host kernel's normal user-space interface. The backend is split into a
small kernel driver and the minimal policy transport inside the policy engine.
The driver is mechanism; the policy engine decides. The OS personality owns the
real host handles and performs ordinary host calls after policy. The backend is
per host OS: a Linux kernel module on Linux, a signed Windows driver on Windows,
and a native backend for a native host. No backend carries an OS personality or
translates guest syscalls.

## Backend is not a personality

A backend knows how to make host memory executable, how to trap a fault on
this kernel, how to switch an address space and how to read the host timer. It
does not know what an ELF or PE file is, what a Linux `openat` or a Windows
`NtCreateFile` means, or what a guest process is. Those are the personality
and, across OS families, the optional translator.

The distinction keeps the layers testable:

- OS personality: guest semantics and state;
- OS runtime layer: OS- and kernel-version-dependent high-level functions next
  to the personality, such as page mapping;
- translator: stateless mapping between guest and neutral operations;
- policy engine: ALL policy decisions, discovery and handlers;
- callback agent and workers: one least-privilege agent, plus one dedicated
  worker process per retained callback; the driver verifies the child code
  hash, seals the worker and queues the credential snapshot;
- host backend: mechanism, privileged host access and a direct event and
  decision interface with the policy engine.

The backend never chooses policy and never receives a raw syscall number from
untrusted code. A policy decision names a neutral operation and a capability.
The personality performs ordinary host calls on the real handles it owns; the
driver performs only the privileged operation that needs Ring 0.

## Driver responsibilities

The kernel driver owns:

- **address spaces**: create, destroy, switch, map and unmap task memory; set
  page permissions; synchronize TLB state after a change;
- **traps and faults**: syscall entry, page faults, debug exceptions,
  privileged faults, single-step and any other event the architecture raises;
- **timer and preemption**: hook the host timer pulse, record that a task is
  due and notify the Ring 3 runtime without sleeping in the hook;
- **context**: save and restore host-owned debug state; keep the OS-personality
  execution context and per-task control blocks safe. Task context save and
  restore belong to the Ring 3 personality;
- **hardware access**: debug registers, single-step control, page table
  ownership and, where the platform supports it, MPK or another domain
  mechanism;
- **cached enforcement**: cached policy state, policy generation, task and box
  identity, and the positive delegation capability table;
- **host operations**: validate and perform only the privileged host operation
  that needs Ring 0. Ordinary host calls are performed by the personality on
  the real host handles it owns after policy;
- **direct policy interface**: report faults, user writes, traps, events and
  requests directly to the policy engine, and receive decisions, generations,
  requests against existing capability records and privileged operations
  directly from it;
- **role identity**: identify the policy engine by executable path, never by
  name, argv, environment, socket path or a user-space claim. The path is owned
  by the ushield user and writable only by that user; root can change it.
  Accept exactly one policy-engine connection; expose no instance list, PID
  selection or token. An impostor that connects first can only block the
  endpoint, not gain authority; root can evict it and record an IOC. The kernel
  module trusts nobody, not even the userspace module, and still validates every
  request against its own records. Recognize the callback agent by its path too.
- **narrow callback credential and termination authority**: record each
  authenticated callback submission and its full owner credentials; verify a
  fresh child of the callback agent and an unconsumed one-shot grant; install
  the exact submitted image and the owner's full credential snapshot into that
  child and seal it. Grant the agent a worker-bound termination permission for
  that child only, so the agent can kill it directly later after the UID
  change. The driver never creates an arbitrary user process or hands
  credentials to the policy engine or callback agent.

It does not own the runnable table, evaluate rules, group memberships, shares,
discovery views, scheduling weights, OS policy or instruction semantics for
ordinary guest code. Instruction decoding and handler bodies belong in Ring 3.
A driver that grows a policy evaluator or an ELF loader has broken the layer
boundary.

The driver is not a VFS, an object broker or a handle-injection layer. The OS
personality owns the real host handles and performs ordinary host calls on them
after policy. The driver traps, enforces page permissions, caches policy and
delivers timer and events.

## Linux backend

The Linux backend is a kernel module plus a Ring 3 runtime and policy process.
It needs the usual Linux mechanisms:

- page table and permission manipulation for the runtime and task mappings;
- page fault and syscall entry interception through a supported or pinned
  kernel interface;
- timer hooks or deferred work to notify the OS personality of a due tick;
- debug register save, restore and exception chaining;
- context switching support, or a native context trampoline where the kernel
  interface permits it.

The kernel interface is a real engineering risk. Debug exceptions, page
faults, syscall entry and timers belong to the host first; the module chains
from them without clobbering the host's handlers. The module must not leak a
spurious `SIGTRAP`, `SIGSEGV` or timer signal to the execution loop. The exact hook
mechanism, the supported Linux versions, and how much of the context switch can
stay in Ring 3 are open decisions. The target is a pinned LTS kernel and a
small, auditable patch surface, not a promise of every distro kernel.

The Linux backend does not put policy in the module. It keeps only the
enforcement state the Ring 3 policy engine compiled and talks directly to the
policy engine when an answer is missing, invalid or needs a handler.

## Windows backend

The Windows backend is the physical driver plus the policy and runtime
processes for Windows. It needs the equivalent primitives:

- process and address-space manipulation, page protections and TLB control;
- syscall, fault, debug and timer interception with correct exception
  chaining;
- a context entry path for the global OS-personality loop;
- handle-based access to devices, files and kernel services;
- a signed driver that installs and updates under the normal Windows boot and
  security rules.

Windows adds its own constraints: PatchGuard, HVCI, driver signing, build
profiles and kernel version differences. The backend cannot assume a private
patched kernel. A supported interception mechanism, or a combination of
supported mechanisms, must be chosen per Windows build profile. The policy
model stays neutral; a Windows policy names Windows objects and neutral
operations, not Linux syscall numbers.

The Windows-on-Windows path uses this backend directly with the Windows
personality and no translator. Linux-on-Windows adds the Linux personality
and a Linux-to-NT translator later.

## Page permissions and memory

The CPU is the memory firewall. The backend programs page permissions so the
CPU checks every execute, read and write at native speed. A forbidden access
faults; the driver reports the fault directly to the policy engine, which
decides whether to deny, kill, emulate or map a page. Allowed memory does not
pay a software check.

The backend must handle:

- per-task or per-box maps and the choice between shared and private maps;
- copy-on-write for shared images and templates;
- permission changes after a policy update or a code write;
- TLB invalidation across every core that runs the task;
- mapping on demand and prefaulting hot regions;
- the ownership check that a page belongs to the task's box.

Hardware page permissions are per address space, not per task within a shared
map. If two tasks share an address space they can share page permissions only
while their permission and hook sets are identical. Otherwise the backend
needs per-task page tables, separate maps, MPK domains or another isolation
mechanism. This is the central open question in the memory design.

## Driver to policy interface

The interface is bidirectional, direct between the driver and the policy
engine, and capability-based. It is not a single request/response RPC and not
a raw host syscall pass-through.

On the policy side, a minimal policy transport owns the shared ring,
notification and zero-copy message movement. The policy core sees neutral
events; only the transport knows the host-specific ioctl or driver details.

Traps and events go up:

- syscall, page fault, user write, debug event, privilege fault, single-step
  and timer;
- an operation that needs a handler or a policy decision;
- a request for a host object or a capability that the driver does not have;
- completion or error status for a host operation.

Decisions and state go down:

- a decision for a pending event, bound to the task and operation;
- compiled policy state for a hot path;
- a policy generation update and invalidation.

Delegation-capability changes, role registration and other administrative
control operations are not policy-engine messages. They use separate control
operations whose caller is authenticated by the driver.

All crossing data uses fixed-width fields and fixed ABI structures. No kernel
pointer, function pointer or arbitrary host address crosses the boundary.
Guest buffers are described by address, length and access direction and are
validated against the task's memory map and box. Lengths are bounded. An
operation identifier comes from a fixed allowlist. The driver keeps its own
record of the task, box, operation, concrete object, rights, size, generation
and expiry and validates the request against that record.

The driver does not trust a "policy said allow" bit on its own. A policy
decision is necessary but not sufficient: the capability record, object
ownership, page permissions and generation must also match. A request that
names a different object than the record permits is denied.

## Role identity and path trust anchor

The driver never accepts a process as the policy engine, supervisor or callback
agent because of its name, argv, environment, socket path or a user-space
claim. It identifies the policy engine by executable path. The path is owned by
the ushield user and writable only by that user; root can change it, which is
the deliberate recovery door.

The driver accepts exactly one policy-engine connection. It does not list
instances, hand out tokens or let a client pick a PID. The first process that
opens the connection and presents the right ioctl becomes the endpoint. An
impostor that connects first can only cause a denial of service: the kernel
still trusts nobody and grants it no authority, and root can evict it and treat
the connection as an IOC. That is the deliberate tradeoff: a small, visible DoS
is better than a token protocol or an instance list that adds attack surface.

The kernel module trusts nobody, not even the ushield process. The path only
selects the message endpoint; every request is still checked against the
driver's own task, box, object, rights, size, generation and expiry records.
A process that merely claims to be µShield has no authority. A second process
cannot become a second endpoint; it is just the impostor described above.

An event and its answer are bound to a driver-issued pending request, task,
box and policy generation. A response from the wrong task, a stale request or a
different generation is rejected. No policy-engine connection means missing
missing decisions deny, freeze or kill; the driver never falls back to allow.

The policy-engine connection is a message endpoint, not a privilege. It may
receive driver events and return decisions, compiled policy generations and
requests against existing driver records. It cannot:

- receive host-root ambient credentials or change its own UID, GID or caps;
- register itself, another policy engine or a callback agent;
- install, change, retarget or revoke a delegation capability;
- create or alter a callback submission or its owner credentials;
- name a host object, task, box or right that the driver does not already
  record;
- bypass page permissions, process ownership, object checks or generations.

A delegation-capability change and callback-agent registration are
administrative control operations. The driver checks the caller's supervisor
role itself, not a policy-engine message. The policy engine does not inherit
the supervisor role even if both roles are deployed in one process.

The supervisor role is the host root under another name. Host root is always
accepted and receives the role for free and without authentication, for one
reason only: so root cannot lock itself out of its own system. A non-root
process becomes supervisor only through explicit policy, currently a password
that host root has enabled and the driver verifies; a future version may pin
that identity more strongly. Host root can clear the password or revoke the
role. Because supervisor and root are the same authority, a compromised
supervisor is a root compromise by definition. The callback agent is identified
by its path, and its fresh children are checked against the driver's callback
record. An unrecognized process cannot make its child a callback
worker; the driver requires the fresh child of the recognized agent and an
unconsumed user submission record.

No target component needs host-root ambient credentials to obtain driver
authority. The OS personality and callback agent may perform ordinary host
calls only with their own host credentials. Running any component with root
ambient credentials would make its compromise a root compromise outside this
model.

µShield applies zero trust to every component: the policy engine, callback
agent, workers, translator, OS personality and every client are never trusted
by name, path or claim. Even the kernel module does not trust the userspace
µShield process; the path only selects the message endpoint. The supervisor is
the single deliberate exception, because it is the host root under another
name. Root gets the role for free so it cannot be locked out, and it can always
replace the trusted path or callback-agent identity, or patch the module
itself. That backdoor requires host root, not user space. Breaking through it is
a host security event, not a µShield design flaw.

## Delegation capabilities

A delegation capability is the only way ordinary policy can reach a host
operation that the driver would not perform for every task. It is installed
or changed by the supervisor, which is the host root under another name,
through a control operation, not by the policy engine. The driver verifies the
supervisor role and the capability contents itself.

A capability records:

- the box and optional task scope;
- the operation class and fixed operation identifier;
- the concrete host object, represented by a typed handle or object record;
- permitted rights such as read, write, execute, map or device use;
- byte or range limits;
- the policy generation and an expiry or revocation state;
- the backend and driver that own the object.

Examples are a box-scoped GPU capability, a task-scoped host descriptor
capability, or a host-kernel service capability for a synthetic driver. A
capability never grants an arbitrary kernel function pointer, arbitrary
physical memory or an unrestricted raw syscall number.

Revocation marks the record invalid and wakes any pending wait. A stale
generation, a revoked or expired capability, a missing object or a growing
request fails closed. The driver denies, freezes or kills; it never falls back
to a prior allow.

Every delegation is explicit and traceable. There is no ambient host path to
hide in: a host effect exists only when a capability record names the box or
task, the operation, the concrete object, the rights and the generation. That
makes a broad or mistaken grant visible and revocable, and it means a
compromised policy engine or handler cannot quietly widen host access
beyond what the driver's records already allow. A policy decision can select
among recorded capabilities; it can never add, widen or retarget one.

A compromised supervisor is a root compromise by definition, because
supervisor and root are the same authority on the host. There is no boundary to
cross and no user-space escalation to perform. Host root remains the recovery
authority and can clear the supervisor password, revoke capabilities and unload
the driver.

## Process separation and trust

The policy engine and OS personality are the host Ring 3 logic and stay
small. They are not the kernel driver and not the translator. The supervisor
is an ordinary Ring 3 process that holds the root-equivalent supervisor role and
`/dev/ushield` client: it opens the device and uses the ioctl UAPI like any
other user-space process. It has no special trust path; box creation and
supervisor authentication go through the driver, which inspects every request
and keeps its own independent list before the policy engine is updated. The OS
personality owns the real host handles for the objects it serves; the OS
runtime layer, optional translator, guest code, synthetic kernel, callback
agent and callback workers never receive a driver handle. The translator sees
the box rootfs and the policy-gated host interface, not the host directly. The
callback agent has no µShield delegation and no user credentials; it forks a
fresh worker per retained callback and can only start, invoke, pass arguments to
and read results from it. The driver grants the agent a kill-only permission
bound to that specific worker, so the agent can force-terminate it directly
without another driver round trip, but cannot signal other user processes or
touch the worker's memory. The policy engine and callback agent cannot choose a
UID or supply callback bytes at launch. Only the driver can install the exact
image and full credentials from the submitting user's authenticated
`/dev/ushield` record into that fresh child. Live callbacks stay in the
registering process instead.

That separation is a security requirement, not a convenience. A translator
compromise must not become a host-kernel call. A policy-evaluator memory bug
must not become arbitrary host-kernel execution: the driver's allowlist,
capability ownership and object checks still bound what the evaluator can ask
for. The driver itself remains TCB; a kernel memory corruption there is a host
compromise, which is why it stays small and auditable.

The OS personality may perform ordinary Ring 3 host calls needed for a
policy-approved operation, but it receives the operation and capability from
the policy engine and cannot accept an arbitrary host request from a translator
or guest. Where a host operation needs Ring 0, the driver performs it only after
its own validation.

## Platform matrix

| Host backend | Driver form | Native personality | Foreign personality |
| :--- | :--- | :--- | :--- |
| Linux | kernel module | Linux | Windows via translator, later |
| Windows | signed driver | Windows | Linux via translator, later |
| Native host | native driver | native | foreign via translator, later |

WSL is not a host backend. WSL1 has a closed kernel translation layer that is
not exposed as a reusable API; WSL2 is a real Linux VM under Hyper-V. A WSL2
or other VM compatibility mode can exist outside the core, but it moves the
workload to a hypervisor path and does not provide µShield's synthetic task
execution or Windows-driver policy plane. See
[architecture.md](architecture.md) for the sources and decision.

## Open questions

- Which Linux kernel hook mechanism gives syscall, fault, timer and debug
  control with the smallest auditable module.
- Which Windows mechanism survives HVCI, PatchGuard and driver signing across
  supported build profiles.
- How page permissions, debug slots and TLB state are shared safely with host
  debuggers, perf and other workers.
- Whether tasks in a box share one address space, use MPK domains or get a
  private page table, and how the context switch pays for it.
- How the driver and policy engine synchronize a live policy generation
  without a trap on every update.
- How root detects and evicts an impostor that wins the single connection race,
  records it as an IOC, and hands the endpoint back to the real ushield process
  without adding a token protocol.
- How a non-root supervisor identity should be pinned beyond a shared password,
  for example to a key, device or executable, while keeping host-root recovery.
- How a host operation is represented and audited when the backend is a
  Windows driver rather than a Linux module.
