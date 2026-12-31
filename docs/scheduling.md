# Scheduling and execution time

Scheduling is split between three layers so that no layer has to know the
others' policy or hardware details.

- **Neutral scheduler core (Ring 3):** runnable task table, weights and shares,
  slice lengths, accounting, wait reasons and the order of selection. It knows
  tasks and boxes, not Linux nice values or Windows priorities.
- **OS personality:** the global execution layer. It holds the one runnable
  schedule for tasks from every box, converts guest priorities, classes,
  real-time policies and thread groups into neutral weights, shares or
  deadlines, and performs the Ring 3 context switch.
- **Host backend driver:** the timer hook and safe-point delivery. It reports
  that a task is due; the OS personality performs the Ring 3 context switch.

The core decides who runs. The personality explains what the guest asked for
and executes the switch in its global loop. The driver supplies the timer and
the safe switch point. The policy engine may constrain a box's or task's share,
but it does not choose the next task at a timer tick.

Execution is global. The OS personality is a single host thread that runs
tasks from every box in one schedule; per-box arrays can feed the same global
runnable table. The context save and restore happen in Ring 3, not in a
separate kernel stack. This is the deliberate starting design. If measurement
shows it is too slow, a later version can give each box a real host thread.

## Runnable table and time

Execution time is a configurable resource. The runtime keeps the runnable
tasks in an indexed table. Each entries carries the task identity, its box,
its weight or share, its accumulated and remaining time, its wait state and
its saved context reference. When a timer notification reaches the runtime, it
picks the next task at a safe point, saves the current context, restores the
next one and jumps into it. At the end of the table the index wraps.

Shares and weights, slice length, which task or box gets how much CPU and
which task runs first are configuration, not engine constants. A group can
carry a policy override; whether it also changes scheduling weights is policy
configuration, not a group runtime. Tasks waiting on a syscall, a device, an
emulation handler or a host call sit out of the rotation.

The scheduler table, shares, counters and current index are readable and
writable through the engine so tools can inspect and steer execution time
live. A change takes effect for the next selection; it never edits a running
task's stack.

## Timer and preemption

The timer is the host's existing hardware pulse. The backend attaches to that
pulse directly or through a kernel facility and turns it into a preemption
notification for the global OS personality. The hook is tiny and runs in host
kernel context. It cannot sleep or call the userspace policy engine directly.

The hook records that the current task is due and schedules a notification or
deferred work. The actual context save, table advance and context restore
happen in the OS personality at a safe point. A separate process cannot rewrite
the personality's instruction pointer and stack pointer without a ptrace-like
mechanism, so the switch stays in the global execution layer.

A hardware performance counter can add a second configurable trigger, but it
is optional. A counter may be unavailable in a guest or a VM, its width and
events differ across CPUs, and an instruction budget is an approximation. The
timer remains the fallback.

Between ticks, native code pays nothing. A task that never leaves native code
is still bounded by the tick. An armed hardware breakpoint or a policy event
can stop it earlier. The preemption path costs a kernel-to-user notification
plus a context switch, and possibly a page table switch.

## Context switch

A task's architectural state is a struct in runtime memory, not a host
`task_struct`: general registers, instruction pointer, flags, the vector and
x87 area (an XSAVE image), the stack pointer and the segment bases that carry
TLS. Only the running task has its state in the CPU. Everything else is a
frame in the runtime address space plus guest kernel state.

To run a task, the OS personality restores its saved context and jumps to its
instruction pointer with a small assembly trampoline. The trampoline uses a
per-personality control block addressed through a segment base reserved for the
runtime, so it can switch stacks and save the stack pointer without touching a
task register or the task's red zone. It restores the task stack pointer, the
general registers and flags, then finishes with an indirect jump through the
per-personality entry slot. The CPU starts fetching at the task instruction pointer and
executes the mapped image directly.

Saving cost scales with the state that is live when a switch happens. General
registers and flags are about 128 bytes. An XSAVE area can exceed 2 KB with
AVX-512 and XSAVE/XRSTOR is not free; a task that has not used vector state
should not pay for it, but that choice affects how the switch saves state.
TLS is the one base user mode cannot always write. Changing FS/GS base for a
different task uses `wrfsbase`/`wrgsbase` when the CPU and kernel enable them,
and falls back to a per-task execution context or a small Ring 0 assist when
they do not.

A user-space coroutine switch is enough when tasks share an address space:
save and load a stack pointer plus the frame, a few dozen cycles. Tasks with
different page tables need a map switch, with CR3/PCID or the platform
equivalent and a TLB cost. MPK domains are the middle option where the CPU
enforces them. Whether tasks in a box share one map or keep separate maps is
still open because page permissions and debug slots are per address space.

## Scheduler invariants

- The timer hook only records work; it never switches stacks or mutates the
  OS personality's context.
- A task switch happens at a safe point in the OS personality that owns the
  global schedule.
- A task waiting on a policy decision, a handler or a host call does not run.
- The core does not embed Linux nice values or Windows priorities; the
  personality maps them to neutral weights.
- Guest code cannot set a weight that bypasses its box policy or supervisor
  limits.
- Accounting records actual execution time per task and box and is readable
  live.

## Open questions

- What preemption latency and context-switch mechanism set the time-slice
  guarantee when native code never raises a policy event.
- How the scheduler exposes and controls shares, weights and preemption live.
- Whether tasks in a box share one host memory map or keep separate maps, and
  how much of the address space tasks share.
- How real-time guest classes map to neutral weights without giving a guest
  unbounded priority over the host.
- How execution time spent in the policy engine, a handler or a host call is
  accounted to a task and a box.
