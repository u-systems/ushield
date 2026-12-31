# Open questions

These are the decisions not locked by the current architecture. Resolved
questions are recorded in the design documents and are not repeated here.

## Policy and objects

- What is the canonical resource key for `add`, `sub` and `mut` in each class:
  path, inode, file descriptor, address range, port, device, syscall,
  instruction or another stable object handle?
- How much syscall-level detail should the neutral operation and policy rules
  expose, compared with verbose resource and operation names? The goal is a
  stable model that works for both Linux and Windows objects, not one rule
  language per guest OS.
- How do combined actions work in one rule: `LOG` with `ALLOW` or `DENY`,
  `HOOK` with a veto, an `EMULATE` handler that also logs, and the precedence
  when two actions apply to the same object?
- Can an `EMULATE` handler ask for a nested host operation, and how are that
  operation's policy decision, recursion limit and failure mapped back to the
  guest?
- What are the exact return and side-effect rules for `HOOK` when the observer
  cannot answer, times out or dies? Does the operation continue natively or
  fail closed?
- How are rules ordered between resource specificity and scope specificity:
  does a process-specific broad rule beat a box-specific narrow rule, or does
  specificity come before scope?
- How do rules and views combine when a rule grants an object that is absent
  from the box's folded environment or discovery view?
- How is resource identity expressed and audited when policy renames, adds or
  replaces a descriptor, binds a named resource to a host address, or routes a
  guest path to another object: as a rule, a handler, a share or a synthetic
  view, and how does it interact with use and discovery?
- How are concurrent invocations of one per-callback worker ordered: serialize
  and queue, reject, or allow additional workers for the same immutable
  callback image?

## Groups and shares

- How are two or more groups containing the same task or box ordered when their
  rules conflict?
- Who may create a group, add or remove a whole box or process, and edit its
  policy? Group ownership and ACLs are not defined.
- Does a group override only rules, or also the box baseline and folded
  environment?
- How does an explicit share interact with a conflicting deny in the
  recipient's process, box or group policy: is the share an allow grant
  subject to that policy or does it override it?
- How are shares named, discovered, revoked and expired? Does a share to a box
  apply to tasks created later in that box?
- Which resource classes can be shared: paths, ports, pipes, descriptors,
  devices, GPU allocations, memory ranges, namespaces and so on?

## Nested boxes

- How does an enclosing box combine with the existing resolution order? Is the
  outer box an inherited upper bound above group and process rules, or a
  separate rule scope that only caps what can cross the nesting boundary?
- How does a resource leave the outer box and enter an inner box: through an
  ordinary share, a parent-child delegation grant, a synthetic mount/view, or
  all three? Does the inner box get its own capability record for the object?
- What can an outer scope see of an inner box: only that it exists as a child
  scope, or also its tasks, resources, events and policy? Guest processes see
  only their own box, while the Supervisor's policy engine needs an explicit
  management view of nested scopes.
- Where is the Supervisor's management interface for nested scopes hosted and
  authenticated? It must not appear in either box's guest-visible space, and a
  guest process must not be able to call it by guessing an identifier or
  address.
- Who may create, pause, freeze, clone, delete or reconfigure an inner box,
  and what ACL or ownership rule applies to a nested scope?
- Do nested boxes share the outer runtime's workers and address-space
  machinery or get a scoped worker set, and how are execution shares and
  accounting reported through the enclosing chain?
- What happens atomically when an outer box is frozen, dumped, thawed or
  destroyed with running inner boxes?
- Is there a depth limit or cycle check for nesting, how are nested box
  identities represented for shares and audit, and can a group span boxes at
  different nesting depths?
- Can an inner box use a different OS personality or synthetic kernel from its
  outer box, and how does the optional translator behave for a nested guest?

## Tasks and OS personalities

- Whether tasks in a box share one host memory map or keep separate maps, with
  the resulting page-permission, hook-set and TLB tradeoffs. MPK domains are
  the middle option.
- Whether fixed box-wide image addresses are acceptable for shared code and
  templates, or per-process ASLR needs private image versions.
- How a dynamic loader runs and how its relocations, generated code and
  self-modifying code interact with page permissions and hook placement.
- Whether the transitional `SEAL` carrier remains as a compatibility mode for
  an existing host task alongside the synthetic task path.
- What full guest process semantics are required first: threads, waits,
  signals or structured exceptions, credentials, job objects and parent-child
  relationships.
- How static filesystem views, `/proc`, registry views and other synthetic
  views stay consistent with live grants and with per-task descriptors.
- How the synthetic kernel versions and exposes the Linux module symbol/ABI
  surface and the Windows driver API surface, and how unsupported modules or
  drivers fail without patching or host access.
- How a host-wide delegation is represented, reviewed, audited and revoked
  without turning a policy edit into unrestricted kernel authority.
- How guest scheduling semantics map to neutral weights without giving a guest
  unbounded priority over the host.

## Execution and policy interface

- What preemption latency and context-switch mechanism set the time-slice
  guarantee when native code never raises a policy event.
- Where the per-task cached policy state lives and how it follows task
  creation, clone, exec and policy-generation changes.
- Which hot decisions are worth caching in the kernel cache, and what the
  update protocol is when policy changes live.
- Whether a page with more hooks than hardware slots uses hardware single-step
  for every instruction or refuses the hook.
- How debug registers and page tables are shared safely with host debuggers,
  perf and other workers, and how TLB shootdowns work for per-task hook sets.
- How the architecture handler maps a privilege fault to a box operation
  without pulling instruction decoding or register semantics into the core.
- How instruction-level hooks are placed when a guest image shares pages
  across tasks with different hook sets and permission rules.
- How signal, fault and single-step behavior stays self-consistent when the
  driver or policy engine observes or emulates an event.

## Boxes and native handles

- Whether hidden metadata should live in a separate `internal/` tree or inside
  one rootfs with a secure hidden marking. A single rootfs must prove that the
  guest cannot discover the data or infer it through timing or side channels.
- How much compatibility synthesis is still translation rather than a second
  kernel. The line is the amount of guest-internal state, scheduling, VFS and
  network semantics that the unit owns.
- How many operations need a synthesized object or a callback mapping instead
  of a real host handle, and what the performance cost of the guest-to-host
  handle map is on each host.
- How Windows provides the equivalent of the Linux handle and discovery model:
  job objects, AppContainer, silos, object namespaces, a filter driver or a
  mix, and which of those is available across supported Windows versions.
- What a snapshot captures exactly: environment only, task contexts, live
  memory pages, handle tables and device state. The consistency rules for a
  running box are still open.

## Host backend and kernel boundary

- Which Linux kernel mechanism gives syscall, fault, timer and debug control
  with the smallest auditable module, and which kernel versions are supported.
- Which Windows mechanism survives PatchGuard, HVCI, driver signing and build
  profile differences across the supported Windows versions.
- How the Linux and Windows backends chain exceptions without leaking spurious
  signals to workers.
- How the driver and policy engine synchronize a live policy generation, task
  membership and revocations without a trap or round trip on every update.
- How a policy-side memory bug is bounded when the policy engine is
  path-identified but the user-space code is large and may be compromised: the
  driver allowlist, capability records, object ownership and page permission
  checks are the backstop, but the exact validation protocol is still open.
- How root detects and evicts an impostor that wins the single policy-engine
  connection race, records it as an IOC, and restores the real endpoint without
  adding a token protocol.
- How a non-root supervisor identity should be pinned beyond a shared password,
  for example to a key, device or executable, while keeping host-root recovery.
- How host operations are represented, validated and audited when the backend
  is a Windows driver rather than a Linux module.
- Whether the synthetic kernel and its user tasks use one address space with
  MPK domains, a per-task page table or another isolation primitive.

## Translation

- What the first concrete Windows-on-Linux operation set contains beyond the
  console subset: which file, process, thread, memory, wait and system
  information calls are required for the first real workload.
- How a translator resolves a host object without causing a side effect while
  policy still needs the concrete target to make a use or discovery decision.
- How blocking, asynchronous, cancellation and restart behavior maps across
  ABIs when one guest call produces several neutral operations.
- How a Windows access mask, opened object access and handle duplication map
  to neutral rights without losing policy granularity.
- How Windows build and Linux kernel/architecture version profiles are
  generated, reviewed and tied to capability flags.
- How device and GPU operations map across OS families when the guest API and
  the host backend have different object models.
- Whether and when Linux-on-Windows needs a separate Linux-to-NT translator
  beyond the Windows-on-Linux direction.
- How much of a foreign guest's synthetic view (Windows registry, Linux
  `/proc`, mounts, environment, credentials) is generated by the personality
  versus presented as a policy view.

## Tests, tooling and rollout

- How executor unit tests, policy tests and full task integration tests are
  structured before the synthetic task runtime exists.
- How live policy updates, stale generations, revoked capabilities and
  host-backend failures are tested for fail-closed behavior.
- How the transitional in-kernel policy table is migrated to the Ring 3 policy
  engine without breaking the current smoke tests.
