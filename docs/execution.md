# Execution and the OS runtime layer

This document covers execution only: how guest code runs directly on the CPU,
how the OS runtime layer supplies OS-dependent functions beside the OS
personality, how hardware events reach the host backend driver and policy
engine, what the hardware limits are and what the paths cost. Policy, boxes,
groups, translation, the synthetic kernel and scheduling have their own
documents. See [architecture.md](architecture.md) for the map.

This is a design note, not an implemented feature. Today `ushield.ko` stores
policy and `ushield-run` builds a userspace environment; nothing traps a
running workload yet. The target design is below.

## The CPU is the fast path

The image's raw bytes are mapped at their virtual addresses and the CPU
fetches them directly. The image is never copied, moved or rewritten, so a
program that reads its own bytes sees exactly what it was given.

The CPU is the validator:

- instruction fetch is checked against execute permission;
- load and store are checked against read and write permission;
- privileged instructions are checked against the current privilege level;
- syscall entry and armed hardware breakpoints raise a hardware event;
- the timer raises its asynchronous notification.

µShield does not duplicate those checks in software. Native code pays nothing
until the CPU itself raises a trap or an interrupt. Control reaches the host
backend driver only at one of those hardware events or at an explicit call into
the box kernel interface. The driver reports faults, user writes, traps, events
and requests directly to the Ring 3 policy engine.

When finer control is requested, it is expressed in hardware state: page
permissions, hardware breakpoints, single-step traps or privilege faults. If
executable memory is writable and policy allows the store, the CPU sees the new
bytes directly; if policy forbids the write, page permission makes the store
fault. Changing policy changes page permissions, hook placement or cached
policy answers, not the code bytes.

## The OS runtime layer

The OS personality holds synthetic-OS-specific logic and guest state, and its
logic is cross-platform. It calls an adjacent OS runtime layer for OS-dependent
high-level functions: mapping and unmapping pages, creating and switching an
address space, context and trap plumbing, and related per-kernel details. The
runtime layer has a concrete implementation per host OS and kernel version.

This is the layer that turns a personality request such as a mapping into
concrete page, permission and context changes for the task. It is not a policy
layer, does not hold a raw driver handle and does not decide access. It submits
its requests through the policy-approved host path. It is also not an execution
gate: it supplies services to the OS personality, while the host backend driver
handles hardware events and talks directly to the policy engine.

## The switch

Every operation a task performs runs on the CPU. The host backend driver sits
on the events the CPU raises when a check fails or an event is armed:

- a syscall enters the kernel through the syscall instruction; the driver sees
  that entry and reports it to the policy engine if it is not a cached answer;
- an access to a page without permission faults to the host kernel, and the
  driver reports the fault directly to the Ring 3 policy engine;
- an armed hardware breakpoint stops at its instruction before execution;
- a privileged or single-step fault reaches the driver, which reports it for a
  policy decision or emulation against box state through the OS runtime layer;
- the timer pulse notifies the runtime that a time slice ended.

The driver reads the per-task cached policy state on entry. A cached allow,
deny or kill resolves without a Ring 3 trip. A hook, an emulation, an unknown
case or a missing valid decision is reported directly to the Ring 3 policy
engine, which owns resolution and sends live handler requests to the
registering process or sends retained handler requests to the callback agent,
which relays them to the callback's dedicated worker. The agent has no user
credentials. The driver creates and seals each worker from the user's original
`/dev/ushield` submission, then stays out of the per-invocation callback path.

## Host handles and object acquisition

The OS personality is one host process and owns the real host handles for the
objects it serves. A synthetic task has a guest handle table; an entry may map
to a real host handle or to a synthesized object. The guest handle number does
not have to match the host handle.

Object acquisition is programmatic. When a guest opens a file, creates a
socket, binds a port, connects or opens a device, the driver traps the call and
the policy engine decides. The personality then opens or creates the real host
object, stores it in its native handle table and returns a guest handle. The
mapping can be a callback, so the engine can decide what a resource is and what
it should be named.

After acquisition, ordinary read, write, send, recv, ioctl and mmap run on the
real host object. The host kernel does the work. No namespace and no kernel fd
injection are required, because the host kernel already knows the personality
process and its handles. On Windows the same shape uses real Windows handles
and the Windows object manager.

Discovery is separate. A native listing can be filtered; a virtual mapping can
return a synthetic listing. The driver is not a VFS or an object broker; it
traps, enforces page permissions, caches policy and delivers events and the
timer. The personality owns the host handles and performs the ordinary host
calls.

### Fast path and slow path

The fast path is the cached case. The driver checks the task's policy state;
the personality maps the guest handle and performs the host call; the host
kernel does the work. Allowed memory never enters the policy engine because
page permissions are the check. Allowed read, write, send, recv, ioctl and mmap
run on the real host handle. No policy transport round trip, callback or
translator is involved.

The slow path is the case where the cache is not enough: an unknown or changed
resource, a `HOOK` or `EMULATE` handler, a synthetic object, a discovery
answer, a cross-OS concept with no native equivalent, or a decision that must
be made now. The event goes through the minimal policy transport to the core,
which resolves it and optionally calls a handler or translation unit. Emulation
is slow because emulation is the work, not because the implementation is poor.
It is the price of exact control over what is emulated, where, when and how.

Cross-OS uses the same split. With a real host equivalent, the translation unit
maps the call to the host operation on a real handle and the host kernel does
the work. Without one, the unit synthesizes the view or consults sidecar data.
Same-OS has no translator and therefore the smallest slow path.

## Stopping a task: two mechanisms

The base uses the same hardware mechanisms an OS uses. Code runs unmodified
in our mapping, and nothing is rewritten in the image, so a program that reads
its own bytes sees the original bytes. Control returns to the driver and policy
path through two mechanisms with different jobs:

- **asynchronous, by time:** the host timer pulse, or an optional performance
  counter, can stop a task that is running freely and hand CPU time to another
  task;
- **synchronous, by event:** syscall entry, page permission faults, hardware
  breakpoints, privilege faults and single-step faults stop a task at a
  specific event.

### Asynchronous: time

The timer is the universal source: the host backend attaches a small hook to
the existing host timer event and turns it into a preemption notification for
the global OS personality. The hook is tiny; scheduling policy and execution
shares live in the Ring 3 scheduler core. A hardware performance counter can
add a second, configurable trigger, but it is optional: a counter may not be
available in a guest or a virtual machine, its width and events differ across
CPUs, and an instruction budget is an approximation rather than an exact count.
The timer remains the fallback.

The interrupt runs in host kernel context and cannot sleep or call the
userspace policy engine directly. It may record that the current task is due
and deliver a notification or deferred work; the actual context save, table
advance and context restore happen in the OS personality at a safe point. The
OS personality is the global execution layer: tasks from every box share one
global schedule and one host thread in the first design, and the switch happens
in pure Ring 3. That gives parallelism by time slicing and bounds every task.
The schedule is tunable per task and per box. If measurement shows this is too
slow, a later version can give each box a real host thread.

### Synchronous: events

- **syscalls** enter the kernel through the syscall instruction. The driver
  tests the current task's cache and either resolves the call from the
  cached policy state or reports the frame directly to the Ring 3 policy
  engine. A deny stops before a host side effect; an allowed call is performed
  by the personality on the mapped host handle, and the host kernel does the
  work.
- **memory** is protected by page permissions; a forbidden load, store or fetch
  faults to the host kernel and the driver reports the fault to the policy
  engine, which denies, kills, logs, emulates or asks the OS runtime layer to
  synthesize the access.
- **specific instructions** are watched with hardware execution breakpoints:
  `DR0` to `DR3` and `DR7` on x86-64, `DBGBVR` and `DBGBCR` on ARM64. They
  stop before the instruction executes, without changing its bytes.
- **privileged and single-step events** fault to the driver, which either
  reports them for emulation against box state through the OS runtime layer or
  asks the policy engine for an allowed host effect.

## Hardware limits on hooks

Hardware slots are few, so hooking more sites needs a placement rule, not a
larger window:

- At most `K` hooks can be armed per task, where `K` is the number of usable
  hardware slots.
- A sliding window over pages is safe only when every armed page has at most
  `K` hooks and the task arms hooks for one page at a time; every other page
  with hooks is non-executable. Leaving the armed page for a page with no
  hooks causes no trap, so the bookkeeping must still know which page is armed.
- A page with more than `K` hooks cannot be served by a sliding window. With
  four slots and five hooks on one page, a branch from an armed hook to an
  unhooked site on the same page hits neither a breakpoint nor a page fault.
  Such a page needs a slower path, with the CPU single-stepping every
  instruction under driver control, or the hook request is refused. It is not
  a zero-overhead case.
- Different tasks need different armed pages while sharing code, so they need
  per-task page tables or separate address spaces. Arming, disarming or
  changing a hook set requires TLB synchronization across cores that run the
  task. Tasks can share a map only while their hook sets are identical.

Hardware traps belong to the host first. A debug or page fault is delivered to
the host kernel's exception handlers, and the backend chains from them without
clobbering the host's view. Debug registers are also shared with tools such as
ptrace and perf: host use must be saved, restored or excluded, and per-task
debug state must be swapped with the task context. The driver must never leak a
spurious `SIGTRAP` or `SIGSEGV` to the execution loop.

An execution breakpoint faults before its instruction. After an `ALLOW` or
`HOOK` decision, the driver must execute that instruction once without firing
the breakpoint again, then re-arm it: the x86 resume flag or a temporary
disable plus single-step can do this, and the equivalent exists on other
architectures. Single-step traps every instruction, so it is the dense-hook
slow path, not a substitute for hardware slots on the fast path.

The host kernel sees the global OS-personality execution, one host thread in
the first design, not the synthetic tasks that share it; a privileged host
observer can still inspect that execution and its memory. Guest code cannot
discover the task multiplexing; host root can see the runtime.

## Running a task and keeping the context

A task's architectural state is a struct in our memory, not a kernel
`task_struct`: general registers, instruction pointer, flags, the vector and
x87 area (an XSAVE image), the stack pointer and the segment bases (FS/GS)
that carry TLS. Only the task currently on a core has that state in the CPU;
everything else is a frame in the runtime's address space, plus the guest
state table and policy view.

To run a task, the runtime restores its saved context and jumps to its
instruction pointer with a small assembly trampoline. The trampoline uses a
per-personality control block addressed through a segment base reserved for the
runtime (`%gs`), so it can switch stacks and save the stack pointer without
touching a task register or the task's red zone. It restores the task stack
pointer, the general registers and flags, and finishes with an indirect jump
through the per-personality entry slot. At that point the CPU starts fetching at the
task's instruction pointer and executes the mapped image exactly as it would
any other user code. No syscall, no `iret`, no kernel context switch.

Control leaves native execution only when the CPU takes a hardware event: a
syscall, a page fault, a hardware breakpoint, a privilege or single-step fault,
or the timer interrupt. The host kernel receives the event first; the trap path
either answers from the per-task cached policy state or reports the frame
directly to the Ring 3 policy engine. Handler callbacks go over Ring 3 IPC to
the registering process for live code, or to the callback agent, which relays
to the dedicated worker for copied code. The driver is not in that per-call
path. The task context is saved when the event or a scheduler decision actually
requires it.

Saving cost scales with the task state that is live when a switch happens.
General registers and flags are 128 bytes. The XSAVE area can be over 2 KB
(AVX-512) and XSAVE/XRSTOR is not free; a task that has not used vector state
does not need to pay for it, but that choice is about how the switch saves
state. TLS is the one base user mode cannot always write: changing FS/GS base
for a different task uses `wrfsbase`/`wrgsbase` when the CPU and kernel enable
them, and falls back to a per-task execution context or a small Ring 0 assist
when they do not.

Switching tasks is a user-space coroutine switch when they share an address
space (save and load a stack pointer plus the frame, a few dozen cycles) and a
map switch when they do not (CR3/PCID, TLB cost). The first design runs one
OS-personality host thread, so boxes get parallelism by time slicing, not by
parallel cores. A later version may give each box a real host thread or use one
per core; that is an optimization. Each runnable task has a frame.
Time-slice preemption costs a timer signal at the tick
(microseconds), not at every instruction; a run that never leaves native code
is bounded by the tick, or stopped earlier by an armed hardware breakpoint when
the operator asks for one.

## What it costs

The fast path is the CPU executing the image. There is no per-instruction cost
from µShield. On every permitted memory access the MMU performs the check the
CPU already performs for any process; every permitted instruction runs
directly. µShield adds work only when a hardware check raises an event or the
timer fires.

| Path | What the task pays | Rough cost |
| :--- | :--- | :--- |
| native instruction and permitted memory access | CPU fetch, decode, execute and MMU check | none beyond normal hardware execution |
| cached allowed syscall | CPU enters the kernel, the per-task cached policy state is tested, the personality maps the handle and performs the host call | normal kernel entry plus one cache test and handle map |
| denied syscall | kernel entry, driver cache read, cached deny or direct policy-engine decision | kernel entry plus decision; no host side effect |
| memory fault or denied page | trap to the host kernel; cached answer or direct Ring 3 policy-engine decision | microseconds per event, none while untouched |
| hardware breakpoint | debug exception before the instruction, handler decision, step-over and re-arm | trap plus optional policy-engine and callback work per hit |
| hook or emulate callback | policy-engine decision plus Ring 3 IPC to a live handler endpoint or to the agent and its callback worker per matched event | microseconds per event; frequency is policy |
| task switch | save and restore the register file, switch map if needed | a few hundred bytes of state; amortized by time slice |
| timer tick to preemption | backend turns the host timer pulse into a runtime notification; runtime switches at a safe point | kernel-to-user notification plus context switch; amortized per slice |
| mapping a page on demand | mapping a page of the task's map when touched | microseconds per fault; prefault hot regions |

The cost is the number of hardware events the operator chose to leave armed or
mediated. Leave code and memory allowed and native execution is at parity with
the same code running on Linux. Put a page under policy and every forbidden
access pays a trap; put an instruction under a hardware breakpoint and every
hit pays a debug exception and step-over. Those hardware events are the only
added cost.

The hard parts are hardware integration: owning the host exception path without
clobbering it, preserving debug register use, keeping page tables and TLB state
correct, switching task context, mapping syscall ABIs, emulating the small set
of privileged instructions that fault for a synthetic kernel, handling signals
and threads, and running a dynamic loader and vDSO under the policy. None of
that changes how ordinary task code executes: the CPU runs it directly.
Hardware single-step is the slow mechanism for dense instruction hooks.

## What this is, and what it is not

The result is the task's world model, not a second machine. There is no second
address space in the VM sense, no vCPU and no vmexit, so the cpuid hypervisor
bit stays clear and every VM probe that needs a trap to observe has nothing to
see. But "undetectable" is a spectrum, not a boolean, and the leaks are
concrete whenever a real host task exists:

- timing: a mediated operation is measurably slower than a native one;
- the task's own counters: `getrusage`, `/proc/self/stat` minor faults and
  `minflt` if an access faults;
- signal and trace behavior: a fault-based mediation path delivers a fault,
  and single-step (`TF`) is observable;
- `perf_event_open`, `rseq`, `membarrier`, `userfaultfd` and friends: mediate
  them, or let them read the real machine;
- the memory system itself: TLB, cache and page-fault timing.

The choice is to synthesize those surfaces too or to accept a leak. The CPU
executes ordinary task code directly; the only instruction-level emulation is
the architecture handler for an instruction the CPU already refused, such as a
privileged operation in the synthetic kernel.

Control is exactly the mediated set. Anything left native is the host;
observability and synthesis are proportional to what policy mediates.

## Execution interface requirements

The host backend and OS runtime layer together must provide the execution path
with:

- task context save and restore, including general registers, flags, vector
  state, stack pointer, TLS bases and host-owned debug state;
- address-space creation, switch, page mapping, permission changes and TLB
  synchronization;
- trap entry and event delivery for syscalls, page faults, user writes, debug
  exceptions, privilege faults and single-step;
- hardware breakpoint allocation, validation, step-over and re-arm;
- a timer hook that records a due task and wakes the OS personality without
  sleeping in interrupt context;
- safe host exception chaining that does not leak spurious signals to the
  execution loop;
- a direct interface between the driver and the path-identified policy-engine
  connection for fault, write, trap, event and request reporting and for
  decision, generation, requests against existing capability records and
  operation delivery;
- role identity by executable path for the policy engine and callback agent,
  with the paths controlled by root and the ushield user; exactly one
  policy-engine connection is accepted, with no instance list or PID selection,
  and the kernel still trusts nobody, not even the userspace module;
- Ring 3 IPC paths from the policy engine to live handler endpoints, and from
  the callback agent to the dedicated worker for each retained callback;
- a narrow callback-worker launch operation: verify a fresh callback-agent
  child for an unconsumed user callback record, establish the exact submitted
  immutable image, install the owner's full credential snapshot, seal the
  worker against code or memory changes and grant a kill-only permission bound
  to that worker so the agent can invoke, read the result and stop it directly;
  no general credential-change call;
- per-task cached policy state and its policy generation, with a fail-closed
  path when the state is stale or missing.

The backend validates the concrete task, box, address range and operation; the
Ring 3 policy engine decides what an unknown or hooked event means. Handler
callbacks go over Ring 3 IPC to the registering process for live code, or to
the callback agent and its per-callback worker for copied code. The backend
does not decode ordinary guest instructions or carry OS semantics.

## Open execution questions

- What preemption latency and context-switch mechanism set the time-slice
  guarantee when native code never raises a policy event.
- How the tiny backend chains from syscall entry, memory faults, debug
  exceptions and the host timer while staying small enough to audit.
- How debug registers and page tables are shared safely with host debuggers,
  perf and other workers.
- Whether a page with more hooks than hardware slots uses single-step for
  every instruction or refuses the hook.
- How a box's synthetic kernel and its user tasks share or split an address
  space, and the cost of the chosen switch.
- How writes to executable memory update page permissions and hook placement
  for JIT and `dlopen`.
- How the architecture handler maps a privilege fault to a box operation
  without pulling instruction semantics into the policy core.
