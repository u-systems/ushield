# Tasks, boxes and OS personalities

µShield runs synthetic tasks, not host processes. A task is an execution
context owned by µShield. The host sees the global OS-personality execution and
the memory it uses; it does not see one host process per task.

## Box and runtime

A box is one runtime and one isolation scope. It owns:

- one synthetic task table;
- a policy scope and its folded policy generations;
- a memory and image namespace;
- the views the OS personality presents to its tasks;
- the tasks and per-box arrays that feed the global execution schedule.

Boxes can nest. A nested box is an inner box inside the scope of an outer box
on the same host execution plane. It is not a second µShield installed inside
the outer box and does not add a hypervisor. The inner box has its own task
and runtime context; the enclosing box bounds what it can be granted, and the
inner box can narrow that further. Nesting is a scope relation in the one
policy engine, not communication between two control planes: the policy engine
alone resolves enclosing and inner scopes, and processes inside the box cannot
see, address or call the enclosing scope. A group is not a runtime; it is a
policy override scope that can span boxes and individual tasks. A box starts
closed: with no policy it has no host resource and no host view.

The OS personality is a global execution layer. In the first design it is a
single host thread with one global runnable schedule fed by every box. It
enters a task by restoring its saved context and jumping to its instruction
pointer. The CPU then fetches and executes the mapped image directly until a
hardware event, trap or explicit box kernel call returns control. A task switch
stays in the OS personality; an interrupt only marks a task as due. A later
version may give each box a real host thread, but that is an optimization, not
the starting design.

## What a task is

A task is not a Linux process and has no host `task_struct` or namespace. It
contains:

- an **identity**: `(box, slot)` plus its owner principal;
- an **OS personality**: Linux, Windows or native state definitions;
- an **image**: the raw ELF (later PE) bytes, loaded by µShield rather than by
  the host `execve`;
- a **memory map**: image segments, heap, stack and mappings, each a policy
  object and page-permission subject;
- a **register file**: general registers, instruction pointer, flags, vector
  and x87 state, TLS bases and synthetic kernel state;
- a **guest state table**: fd or handle table, threads, waits, signals or
  equivalents, and guest kernel objects. Policy may add, replace or redirect
  entries in that table, so an fd or handle can refer to a host file, a live
  port or another guest object, but the guest state stays authoritative for
  what the task believes it holds. A guest handle may map to a real host
  handle held by the personality or to a synthesized object; the mapping is
  programmatic and can be a callback;
- a **policy view**: the box fold, group memberships, process rules and
  baseline in force for this task;
- a **scheduler record**: state, weight or shares, accounting and wait reason.

The guest state is authoritative. A translator or handler receives the state
it needs for one call and keeps none of it afterwards.

## Lifecycle

The runtime owns the task lifecycle. `START` loads an image and builds a task.
`PAUSE` stops scheduling it. `DUMP` snapshots context and memory map. `CLONE`
copies both with a policy-defined relationship. `KILL` drops the task. None of
this requires a host signal or ptrace.

A task can wait on a guest operation, an emulation handler or a host call.
While it waits it sits out of the runnable rotation. A blocked task keeps its
saved context in the runtime address space. Guest threads are tasks or
subcontexts defined by the OS personality; the policy layer sees the identity
the personality declares, not a host thread id.

## OS personality layer

The OS personality is the top layer of the stack. It defines what the guest
sees and owns all guest-visible state:

- **image format and loader**: ELF on Linux first, PE on Windows later,
  including dynamic loader, auxv, initial stack and TLS;
- **process and thread semantics**: creation, waits, signals or equivalents,
  exit status, parent and child relationships;
- **syscall and API normalization**: guest ABI numbers and structures mapped
  to the neutral operation model, using a version or capability profile;
- **guest kernel mode**: the synthetic kernel's kernel ABI, entry points and
  box-local state, enough to load real Linux kernel modules or Windows drivers
  without patching them, as described in
  [synthetic-kernel.md](synthetic-kernel.md);
- **views and layers**: synthetic `/proc`, mounts, environment, devices,
  registry or namespace views built from the policy;
- **guest scheduling semantics**: what a guest priority, nice value or thread
  class means when it is translated into the neutral scheduler's weights.

A personality can use the optional translator for a foreign host, and never
needs one on its native host. The personality is one host process and owns the
real host handles for the objects it serves. Synthetic tasks are contexts
inside it. The personality does not decide policy; after policy it performs
ordinary host calls on the real objects it owns. Privileged operations that
need Ring 0 go through the host backend driver.

The OS runtime layer sits beside the personality, behind its cross-platform
logic. It implements the high-level functions the personality needs, such as
page mapping, context and trap plumbing, with a concrete implementation per
host OS and kernel version. It is not a policy layer and does not hold a host
driver handle.

## Images and memory

The image bytes are mapped at their virtual addresses and executed directly by
the CPU. The image is not copied, moved or rewritten, so a program that reads
its own bytes sees exactly what the loader mapped. Page permissions are the
memory firewall: an allowed page runs at native speed, a forbidden access
faults and the host backend driver reports it directly to the policy engine.

The first milestone is a static x86-64 ELF. A dynamic image can later run its
own loader directly on the CPU under the same policy and backend event path,
with the loader's mappings, relocations and generated code treated as policy
objects. Writes to
executable memory, JIT and self-modifying code need a rule for how page
permissions and hook state follow the write. The exact rule is still open.

A box may fold layers and presets into an environment: mounts, environment
variables, device views, kernel profiles and search paths. A layer is policy
and view data, not a runtime. The box fold is the base that the resolver
applies box, process, group and supervisor rules over, from the baseline up to
the Supervisor's ceiling.

## Specializing per box

A box is the natural cache line because it holds one folded policy and one set
of images. Everything a task in the same box runs can share:

- **the folded decision table.** Resolve the box fold, supervisor, group,
  process and box rules and the baseline into an effective immutable table. A
  task's table is keyed by policy generation and its group and process
  memberships, so tasks with identical memberships share one table; a trap is
  a pointer and a lookup.
- **the image and its addresses.** Load one image per box at a fixed base.
  Without per-process ASLR every task sees the same addresses, so code pages
  and branch targets are valid for all of them. Code pages are shared; private
  data, stack and GOT are copy-on-write. A process-specific hook changes its
  page permissions, breakpoints or policy answers; the code bytes and addresses
  stay shared.
- **loaded templates.** A new task from a running image copies the box's mapped
  template and gets a fresh stack instead of repeating load and relocation.
  The loader runs once per box and image.
- **synthesized views and pure results.** Mount, environment, `/proc` and
  device views are computed once per box generation. Results that depend only
  on the box are memoized and dropped with the generation. Results that are
  per task or per call (fds, pids, clocks, counters) are never shared.
- **mapped code pages.** One copy of the image's code pages can be shared
  because the CPU executes the same mapped bytes for every task. New executable
  mappings and writes to code are visible to the CPU directly; page
  permissions and hook sets determine what is trapped.

Fixed box-wide addresses make sharing cheap but conflict with per-process
ASLR. Whether fixed addresses are acceptable or each process needs a private
image is an open question. A process-specific hook set also requires per-task
page tables or separate address spaces, because page permissions and debug
slots are per address space; tasks can share a map only while their hook sets
are identical.

## Synthetic tasks and the host

A synthetic task's memory and register state live in the runtime's address
space. The host kernel sees the global OS-personality execution, its stacks and
its memory. The personality also owns the real host handles for the objects it
serves, while each task keeps its own guest handle table. A privileged host
observer can inspect that execution and its mappings. The guarantee is that
the guest cannot discover or address the multiplexing of tasks; it is not that
host root cannot see the runtime.

The current `SEAL` plus host-PID carrier is a transitional development path: a
host task runs the image on the workload's behalf. The target is the synthetic
task described here. Whether `SEAL` remains as a compatibility mode for
conscripting an existing host task is still open.

## Box bundles and state

A `.box` is the self-contained on-disk form of one box. It is directory-first:
`box/` is the guest-visible rootfs, `internal/` holds hidden metadata and
compatibility sidecars, and `state/` holds an optional snapshot. Everything the
box needs is inside. A base `.box` can run read-only with a RAM delta; an
explicit dump writes the delta back. A snapshot can capture only the
environment or the full live memory of the box. See [boxes.md](boxes.md).

## What the runtime does not do

It does not boot a full guest OS kernel, allocate a vCPU, build a VMCS or run
a device model. It hosts a Ring 3 synthetic kernel ABI that can load real
kernel modules and drivers without patching them. It does not parse policy; the
policy engine does that in Ring 3. It does not decide whether a resource is
allowed; the resolver does that before the driver acts on it. It does not
rewrite the workload's instructions to instrument it; the CPU validates
permissions and hardware events stop execution.
