# Architecture

This document is the target architecture. The current code is transitional:
parts of the policy table still live in the kernel module and the host-PID
`SEAL` carrier is still the working execution path. See the development log in
the top-level README for what is actually implemented.

µShield is a closed-by-default policy engine and a synthetic task runtime. Its
job is to turn every guest operation into an explicit decision before a host
side effect happens, while allowing code that the policy approves to run at
native CPU speed.

## Locked decisions

- A box starts as an empty universe. With no policy, it has no host resources,
  no host visibility and no host access. An unlisted operation meets a deny
  baseline. Transparent and host-mirror boxes are explicit presets or rule
  sets, not the base behavior.
- A box is one runtime and one isolation scope. Boxes can nest: an inner box
  is a nested isolation scope inside an outer box on the same host execution
  plane, not a second µShield installation and not a hypervisor layer. The
  outer scope bounds what the inner box can be granted. Nesting is a scope
  relation in the one policy engine, not a link between two control planes;
  the policy engine resolves enclosing and inner scopes, and processes inside a
  box cannot see, address or call the enclosing scope.
- A group is a policy override scope, not an execution context. It can hold
  whole boxes and individual tasks from several boxes. Group rules override
  member process and box rules, while Supervisor rules remain the ceiling:
  read upward, policy is inherited from the baseline through box, process and
  group scopes to the Supervisor's ceiling.
- Execution is split into separate layers: an OS personality with an adjacent
  OS-dependent runtime layer, an optional translator, the neutral policy
  engine and scheduler core, and a host backend driver. The personality logic
  is synthetic-OS-specific and cross-platform; the OS runtime layer beside it
  implements OS-specific and kernel-version-specific high-level functions such
  as page mapping.
- All policy decisions, state, resolution, discovery, handlers and audit live
  in the policy engine. Handler calls go over Ring 3 IPC to the registering
  process for live code, or to one callback agent that relays to a dedicated
  worker process per submitted callback. The agent is one least-privilege host
  service, not per user, and has no user credentials, µShield delegation or
  driver handle. The driver owns the callback submission record and one-shot
  launch: it installs the exact submitted bytes and the submitting user's full
  child code hash and credential snapshot, seals the code pages so the agent
  can only start,
  invoke and directly terminate it. The driver grants a kill-only permission
  bound to that worker; the agent needs no driver round trip to stop it. A
  compromised policy engine or agent cannot invent a UID or callback image.
  The host backend driver talks directly to the policy engine: faults, user
  writes, traps and events go to the engine, and decisions, generations,
  requests against existing capability records and privileged host operations
  come back.
- The supervisor is the host root under another name. A non-root process
  becomes supervisor only through explicit policy, currently a password and
  later a pinned identity; host root has the role for free and without
  authentication so it cannot lock itself out, and a compromised supervisor is
  a root compromise by definition. It still has no bypass: every user,
  supervisor or not, comes in through `/dev/ushield` ioctls. Box creation and
  supervisor authentication are requests to the driver, which inspects every
  request and keeps its own independent list before the policy engine is
  updated. The supervisor therefore reaches the policy engine indirectly
  through that enforcement path. It is a client like any other and has no
  direct channel to the engine.
- Role identity is checked in the driver, never accepted from a name or claim.
  The policy engine is identified by its executable path. The path is owned by
  the ushield user and writable only by that user; root can change it, which is
  the deliberate recovery door. Exactly one policy-engine connection is
  accepted; no instance list, PID selection or token is exposed. An impostor
  that connects first can only block the endpoint, not gain authority, and root
  can evict it and record an IOC. The path only selects the message endpoint;
  the kernel module trusts nobody, not even the ushield process, and every
  request is checked against the driver's own records. The policy engine can
  route decisions and compiled state but cannot install, widen or retarget a
  delegation capability, alter a callback submission or choose credentials.
  Those are separate supervisor-authenticated control operations, and the
  supervisor is the root-equivalent role. A process that merely claims to be
  µShield has no authority; a second process cannot become a second endpoint.
  The callback agent also receives a worker-bound kill permission so it can
  invoke, read the result and terminate that worker directly without a driver
  round trip. Host root can always replace the trusted path or
  callback-agent identity, or patch the module itself; that is the deliberate
  root-recovery door and the single exception to the otherwise zero-trust
  posture across components.
- The policy engine sits below the optional translator in the operation flow
  and above the host backend driver. It talks directly to the driver.
- The full policy engine, groups, shares, discovery views, evaluator and
  handler bodies live in host Ring 3. Handler bodies are user-supplied
  ordinary C callbacks registered live, and can be submitted to the driver as
  isolated images that outlive their originating process. Live handlers stay
  in the registering process; copied handlers run in their own driver-sealed
  worker process, forked by the one callback agent and credentialed by the
  driver from the user's original submission. The agent has no user
  credentials, µShield delegation or driver handle. The kernel driver is
  mechanism only.
- The synthetic guest kernel runs in host Ring 3 with a synthetic privileged
  identity. It exposes a real kernel ABI so unmodified Linux kernel modules
  and Windows drivers can load into it and run as Ring 3 kernel code. Host
  access is off by default and requires a capability installed by the
  supervisor, which is root-equivalent; explicit policy may grant the whole box
  or the entire host as if the module were running outside.
- Cross-OS translation is optional, stateless between calls, and separate from
  policy. The translator never talks to the driver directly and never makes an
  ungated host syscall.
- Same-architecture native execution comes first. Cross-architecture execution
  needs an emulator and is separate work.
- No hypervisor or VM for the core design. No VMX, no VMCS, no vmexits.

## Layers and flow

```
guest task or synthetic kernel
        |
 OS personality        synthetic OS logic, guest state, cross-platform
        |  ◄──► OS runtime layer   OS/kernel-version high-level functions
        |                          (map pages, context, traps)
        |
 optional translator  pure per-call handlers, one dispatch slot per operation
        |
 policy engine         ALL policy: resolver, groups, shares, discovery,
        |               handlers, audit, scheduler core
        |──► callback agent   one agent; worker per callback
        |                    driver verifies hash, seals image, queues creds
        |                    agent invokes; worker-bound kill stops it
        |
        |  direct bidirectional driver interface:
        |    up: faults, writes, traps, events, requests
        |    down: decisions, generations, capability-scoped requests,
        |          privileged host operations
        |
 host backend driver   address spaces, traps, faults, writes, context support,
        |               hardware access, independent request list
        |
 host kernel and CPU
```

The policy engine is the only layer that decides. The personality describes
what the guest asked for. The translator, when present, maps one guest
operation to neutral lower operations. The policy engine decides whether those
operations and their resources are allowed. The OS runtime layer supplies
OS-specific high-level functions to the personality, not policy. The host
backend driver enforces the cached policy state and performs only the privileged
Ring 0 mechanism; the personality performs ordinary host calls. It reports
faults, user writes, traps and events directly to the
policy engine and receives decisions, generations and privileged operations
directly from it. The driver recognizes a policy-engine connection by its
executable path; a process that merely claims to be µShield has no authority.

The supervisor is separate from the execution path and talks to the kernel
driver like any user-space process, through `/dev/ushield` ioctls. There is no
direct privileged channel to the policy engine: every request is inspected and
recorded by the driver before the policy engine is updated, so the supervisor
reaches the policy engine indirectly. The policy engine sits below the optional
translator in the operation flow and compiles the small state the driver
caches. Guest code, translators and OS personalities never hold a driver
handle.

## OS personality

The OS personality defines what the guest sees and how its state is kept:

- image loading for the guest format (ELF first, PE later);
- guest process and thread objects, their lifecycle, signals and waits;
- the guest syscall ABI and version profile;
- guest memory layout, initial stack, TLS, auxv and loader behavior;
- the guest's synthetic kernel mode and box-local kernel state;
- per-guest views such as `/proc`, mounts, environment and registry;
- the guest's scheduling semantics and how guest priorities map to weights.

State belongs here. A crossing call may use a temporary per-call frame, but no
translator or handler keeps state between calls.

The personality is one host process. It owns the real host handles for the
objects it serves; synthetic tasks are contexts inside it, not host tasks.
Each task has a guest handle table whose entries may map to a real host handle
or to a synthesized object. Mapping is programmatic and can be a callback, so
the engine can decide what a resource is and what it should be named. The
personality performs the host operation on the real object after policy.

Execution is global. Every box runs inside the same OS personality layer, and
all tasks, regardless of box, feed one global runnable schedule. The
asynchronous timer pulse and synchronous events are delivered to this layer; it
saves and restores context in Ring 3 on one host thread. The schedule and the
time each task or box receives are tunable. This single-threaded path is the
starting design; a future version may give each box a real host thread if
measurement shows it is needed.

An OS personality does not make policy decisions. Every host-facing request is
decided by the policy engine. After policy, the personality performs ordinary
host calls on the real host handles it owns; privileged operations that need
Ring 0 go through the host backend driver. The personality is not the host
backend: Linux-on-Linux uses a Linux personality over the Linux backend, while
Windows-on-Linux uses a Windows personality plus the optional translator over
the same backend.

The personality logic is synthetic-OS-specific and cross-platform. The OS
runtime layer beside it exposes the high-level functions the personality needs,
such as page mapping, context and trap plumbing. Its implementation is
OS-dependent and can vary with the host kernel version. It is not a policy
layer and does not hold a driver handle; it owns host object handles, not the
driver handle.

## Optional translator

The translator is a pure dataflow layer between a non-native personality and
the neutral operation model. It is optional. Linux-on-Linux and
Windows-on-Windows run the native personality over the native backend without
one.

The translator is not the guest kernel. Guest-internal semantics such as
process and thread creation, waits, object handles, registry views and
synthetic device state belong to the synthetic guest kernel and OS personality.
The translator only handles host-facing operations whose representation must
change across the OS boundary. Where a host object has no honest equivalent, it
synthesizes the missing view and stores the extra information as hidden
sidecar data in the `.box`; it does not invent a second kernel.

The concrete units are `windows-linux`, `linux-windows` and the other
direction pairs. Each unit is a stateless dispatch module. It sees the box
rootfs and the policy-gated host interface, never the host directly, and it
performs the underlying host operation through that interface on the real
object. It owns no scheduler, memory manager, VFS or network stack, so it is
not a kernel.

It has these properties:

- **Stateless across calls.** It carries no process, fd, mapping or handle
  state. The guest personality and synthetic kernel own that state and pass it
  into the call.
- **One dispatch slot per operation.** A handler body may issue several lower
  operations or none. This is a many-to-many mapping with handler code, not a
  fixed lookup table and not a reversed table.
- **Separate directions.** Guest-to-host handlers and host-to-guest handlers
  are distinct code paths. A reverse mapping cannot be read backwards out of a
  forward handler.
- **Neutral operations.** Handlers speak the shared neutral operation model,
  not Linux syscall numbers. Policy rules key on that model plus the resolved
  host object, so Windows object identity, registry, handles and devices are
  not lost.
- **No direct host access.** A handler may only call the policy-gated host
  interface. It gets no raw syscall, no driver fd and no host pointer.
- **Version profiles.** Guest ABI details live in the personality profile;
  host backend details live in the backend profile. Capability flags describe
  optional behavior.

Details and examples are in [translation.md](translation.md).

## Policy engine and core

The Ring 3 policy engine owns:

- the neutral operation and resource model;
- boxes, groups, principals, ACLs, rules, shares and presets;
- the resolver and its precedence order;
- the use and discovery axes and synthesized discovery views;
- `HOOK` and `EMULATE` handlers and the audit stream;
- handler calls to live processes or callback agents and their per-callback
  workers;
- policy generations and the compiled state sent to the kernel.

Inside the policy engine, a minimal policy transport owns the kernel interface.
It moves zero-copy requests and replies between the driver and the core,
handles the shared ring, notification and serialization, and is the only part
that knows Linux ioctl or Windows driver details. The core above it is pure
cross-platform policy logic and sees neutral events, not host transport
messages. Replacing the host means replacing that transport, not the engine.

The resolver sees the guest identity, the neutral operation and the resolved
host target. It decides before any host side effect occurs. Discovery is a
decision too: hiding an object while allowing an unlisted lookup would leak
the host. The engine is neutral about what the rules say, but a new box starts
closed and the keep-safe baseline is deny.

The engine also defines resource identity, not only access. A rule or handler
can replace or add a descriptor that refers to an open host file or live port,
bind a named resource to an address such as `10.0.3.2`, route a guest path like
`/data` to a service or file elsewhere, or synthesize different metadata. The
guest sees ordinary names; the engine decides what they connect to and what
they look like.

Resource identity is programmatic. A callback can decide what a guest name
means, which host object or socket backs it, and what it should be named. The
same callback surface is what later makes fuzzing and custom wiring cheap.

The policy engine does not run in Ring 0. It compiles the enforcement state and
generation identifiers that the driver caches. The driver never evaluates
policy and never treats a policy-engine message as proof of identity or host
authority. Handler calls go over Ring 3 IPC: live handlers are invoked in the
registering process, and copied handlers are relayed by the one callback agent
to per-callback workers. The driver is the authority for a retained callback:
the submitting user's `/dev/ushield` request gives it the image and the
credential snapshot, and its one-shot launch request verifies and seals the
fresh worker before the agent may invoke it. The driver also grants the agent a
kill-only permission for that worker, so the agent can terminate it directly
without another kernel round trip while still being unable to touch its memory.
The agent has no user credentials, µShield delegation or driver handle. The
driver talks directly to the recognized policy-engine connection for faults,
user writes, traps, events and decisions; it does not invoke handlers.

## Host backend

The host backend mechanism is a kernel module on Linux and a driver on Windows;
the policy transport inside the policy engine is its Ring 3 counterpart. It is
mechanism only:

- create, destroy, switch and map task address spaces;
- set page permissions and synchronize TLB state;
- intercept syscall entry, page faults, user writes, debug events, privileged
  faults, single-step and the host timer;
- save and restore host-owned debug state; the personality performs the task
  context switch in Ring 3;
- deliver timer pulses and events into the global OS-personality loop;
- enforce cached policy state, policy generations and capability records;
- inspect every request into its own independent list before the policy engine
  is updated;
- validate and perform only privileged Ring 0 operations; ordinary host calls
  belong to the personality;

It talks directly to the policy engine for faults, user writes, traps, events
and requests. It never parses ELF or PE, never selects policy, never owns the
runnable table, never implements groups or shares, and never carries an OS
personality. The backend interface is described in
[host-backend.md](host-backend.md).

The driver is not a VFS, an object broker or a handle-injection layer. The OS
personality owns the real host handles and performs ordinary host calls on them
after policy. The driver traps, enforces page permissions, caches policy and
delivers timer and events; it performs only the privileged Ring 0 operations.

The synthetic kernel is not part of the host backend. It is a Ring 3 kernel
ABI environment with a synthetic kernel identity that can load real, unmodified
kernel modules and drivers, described in [synthetic-kernel.md](synthetic-kernel.md).

## Box bundles and state

A `.box` is the self-contained on-disk form of one box. It is directory-first:
`box/` is the guest-visible rootfs, `internal/` holds hidden metadata and
compatibility sidecars, and `state/` holds an optional snapshot. Everything a
box needs is inside; a packed archive is the same tree in one file, not a
transport-only container. A base `.box` can run read-only with a RAM delta, and
an explicit dump writes the delta back. Snapshots can capture only the
environment or the full live memory of the box. See [boxes.md](boxes.md).

## Scheduler core

The neutral scheduler core owns the runnable task table, weights, slices,
accounting and execution shares. The OS personality supplies guest scheduling
semantics and runs the global schedule; the host backend supplies the timer and
switch mechanism. The core decides at a safe point; an interrupt never rewrites
the OS personality's stack.
See [scheduling.md](scheduling.md).

## OS runtime layer and execution

The OS runtime layer sits next to the OS personality, behind its cross-platform
logic. It implements OS-specific high-level functions such as page mapping,
context and trap plumbing, with a concrete implementation per host OS and
kernel version. It does not own policy or a host driver handle.

The host backend driver is where the hardware checks and events run. Allowed
code executes directly on the CPU; page permissions and hardware events are
handled by the driver, which reports faults, user writes, traps and events
directly to the policy engine. The policy engine owns every decision and
handler call.

The trap path is split the same way. A kernel- and architecture-neutral core
consumes neutral trap events; `arch.h` binds a compile-time adapter for the
host. The first adapter is Linux x86-64, with kprobes for syscall entry, user
page faults and error traps, plus a die notifier for debug, breakpoint, GP, NMI
and trap reports. The core never sees a `pt_regs` or an architecture register.
The adapter is opt-in at module load and passes host tasks outside every box
through untouched.

All kernel-to-userspace signals share one compact packet: trap kind, host
pid/tgid/cpu, instruction and stack pointer, fault address and error, syscall
number and arguments, and a timestamp. The kernel carries no task table and
does not decide which synthetic task a host pid belongs to; the policy engine
receives the raw packet and decides. Timer pulses use the same queue, so the
Ring 3 personality can turn them into context switches.

Execution details, hardware limits and costs are in
[execution.md](execution.md).

## Closed by default

A new box has an empty resource view and a deny baseline. No policy means no
host path, no host file, no host device and no host kernel service. The policy
may then open exactly what it wants:

- A rule can allow an operation natively. That includes full host use,
  passthrough, raw device mappings and direct GPU access when the rule grants
  them. Allowed passthrough is a normal native path, not a break in the model.
- A rule can deny use while allowing discovery, or hide discovery while
  allowing direct use. Both axes are explicit.
- A rule can hook a native path with `HOOK` or replace it with `EMULATE` or
  another device driver.

A transparent box is a preset whose rule set and baseline expose the host
one-to-one. A host-mirror box is the same idea with selected host mounts,
devices or services exposed. Neither is the default. A GPU with no rule is
absent and unusable; an `ALLOW` rule can expose the real GPU natively, and
another rule can hide it from discovery or present a different device.

## Policy state, generations and delegation

Policy changes are live. The policy engine compiles a new generation; Ring 0
caches only the small hot entries, per-task cached policy state and positive
delegation capability records. A task's cached entry is valid only for its
policy generation and its group and process memberships. Stale, missing or
revoked state fails closed.

The policy engine cannot enlarge its own kernel allowlist. Installing or
changing a delegation capability is a separate supervisor-authenticated control
operation, where the supervisor is root-equivalent; the policy engine cannot
perform it, even when both roles run in one process. The driver keeps its own
record of box, task, operation, object capability, rights, size, generation and
expiry, and validates each request against that record. A compiled allow can
only select among those recorded capabilities. Full details are in
[host-backend.md](host-backend.md) and
[synthetic-kernel.md](synthetic-kernel.md).

## Cross-OS matrix

| Guest | Host | Personality | Translator unit | Host backend |
| :--- | :--- | :--- | :--- | :--- |
| Linux | Linux | Linux | none | Linux |
| Windows | Windows | Windows | none | Windows |
| Windows | Linux | Windows | `windows-linux` | Linux |
| Linux | Windows | Linux | `linux-windows` | Windows, later |

Windows-on-Windows is the native Windows path and the strongest case for the
Windows backend. Linux-on-Windows is later work: it needs a Linux personality,
a Linux-to-NT translator and the Windows backend. The policy model is neutral
in all four cases; a policy that only names Linux syscalls cannot describe the
Windows backend correctly.

The first milestone is same-architecture x86-64. An ARM64 backend uses the same
policy and operation model, but is later. Running an x86-64 guest on ARM64 or
the reverse needs an emulator and is a separate execution mode, not a backend
detail.

## WSL is not the translator

WSL1 is a closed Windows kernel subsystem (`lxss`/`lxcore`), not a reusable
user-space translation library. Its syscall mapping is incomplete and
behavior-specific; Microsoft declined to release it as reference source in
[WSL issue 12978](https://github.com/microsoft/WSL/issues/12978). WSL2 is a
real Linux kernel in a managed Hyper-V VM, not a stateless translator. Neither
provides a supported API for submitting arbitrary synthetic task contexts.

The official WSL architectural overview is at
<https://learn.microsoft.com/en-us/previous-versions/windows/desktop/cmdline/wsl-architectural-overview>.
Windows syscall research used for the neutral profiles includes
<https://github.com/j00ru/windows-syscalls/>.

µShield does not reuse WSL1 or WSL2 as its translator or backend. A later
compatibility mode could run a real Linux VM through WSL2 or another VM, but
that introduces a hypervisor and moves the workload outside µShield's policy
path. It is not part of the synthetic execution architecture.

## Implementation path

The order follows the dependency direction of the stack:

1. Freeze the operation, resource and decision model with a deny baseline for
   new boxes, including use and discovery, groups and shares.
2. Split the kernel module into a minimal mechanism layer and a Ring 3 policy
   engine with its minimal policy transport and generation-based cache updates.
3. Build the synthetic task path: static x86-64 image loading, task table,
   global OS-personality loop, scheduler and direct execution.
4. Wire one syscall end to end through the driver, policy transport, policy
   engine and personality, including callback workers, page permissions, `HOOK`
   and `EMULATE`.
5. Add discovery synthesis and live policy updates with fail-closed
   invalidation.
6. Add the synthetic kernel in Ring 3: load real Linux kernel modules and
   Windows drivers unmodified through their kernel ABI, run them at CPL3, and
   add supervisor-granted host delegation with policy-controlled access up to
   the entire host.
7. Add nested boxes: an inner box scoped inside an outer box on the same
   execution plane, with the outer scope as a bound and nesting resolved as a
   scope relation in the one policy engine, outside the guest-visible view.
8. Add the optional translator and the Windows backend. Keep WSL out of the
   core path.

The current `SEAL` host-PID carrier remains a compatibility and development
path until the synthetic task path replaces it. It is not the architecture.
