# Policy model

Policy answers one question for every guest operation and every observation:
is this allowed, denied, killed, observed or synthesized, before the host is
touched? It is evaluated in host Ring 3 by the policy engine. The policy engine
is identified by its executable path and bounded by the driver's own
capability records; it is not an unrestricted trusted extension of the kernel.
The driver accepts exactly one policy-engine connection, with no instance list
or PID selection. The kernel module trusts nobody, not even the userspace
module. The driver caches hot answers only inside its own capability records
and enforces them.

Inside the policy engine, a minimal policy transport owns the kernel interface.
It moves zero-copy requests and replies between the driver and the core,
handles the shared ring, notification and serialization, and is the only part
that knows Linux ioctl or Windows driver details. The core above it is pure
cross-platform policy logic and sees neutral events.

## A box starts closed

A new box is an empty universe. It has no host files, mounts, devices, ports,
services or kernel interfaces unless a rule or preset adds them. The default
baseline for an unlisted operation is `DENY`. There is no implicit host
passthrough and no assumption that the workload already knows about the host.

An explicit rule can open anything the policy owns:

- a host path or directory;
- a socket, pipe, stdin/stdout or shared fd;
- a mount, environment value or namespace view;
- a device or a GPU, including raw mappings and passthrough;
- a host kernel operation or syscall;
- a discovery response such as a directory entry or metadata.

A transparent box is a preset that sets an allow baseline and exposes the host
one-to-one. A host-mirror box is a preset that exposes selected host objects.
Both are ordinary policy, not the base behavior. A sandbox preset is the empty
box plus whatever narrow grants it wants.

## Principals and ownership

There is one **Supervisor**, which is the host root under another name, with
full read, write and configure authority over the global policy, principals and
delegation capabilities. Host root receives the role for free and without
authentication, for one reason only: so root cannot lock itself out of its own
system. A non-root process becomes supervisor only through explicit policy,
currently a password and later a pinned identity. The supervisor role is
authenticated by the driver, not claimed by name or executable. The policy
engine never inherits supervisor authority, even if both roles run in one
process. An **Owner** has full authority over the objects it created.
Any principal may create boxes, run tasks and create groups as long as the
supervisor's rules allow it.

Per-principal ACLs are granular to the bit and carry presets such as
`OBSERVER`, `OPERATOR` and `ADMIN`. Ownership never bypasses the supervisor.
The box's contents are still governed by the policy in force.

## Boxes and groups

A box is one runtime and one isolation scope. It owns its tasks, memory maps
and policy. It is the unit that corresponds to a container or a VM, but it is
not a Linux namespace. Boxes can nest: an inner box is a box placed inside the
scope of an outer box. It stays on the same host execution plane; it is not a
second µShield installation and does not bring a hypervisor. The outer box's
policy is an outer bound on what the inner box can be granted, and the inner
policy can narrow it further. Nesting is a scope relation in the one policy
engine, not a link between two control planes or runtimes. The policy engine
alone resolves enclosing and inner scopes; to a guest, only its own box exists.

A **group** is a policy override scope. It owns no runtime and no memory. It
can contain whole boxes and individual tasks from one or more boxes. A group
rule that contradicts a member process or box rule wins; the supervisor wins
over the group. The precedence order is:

1. supervisor rules;
2. group rules for every group containing the task or its box;
3. process rules;
4. box rules;
5. the baseline action for an unlisted resource.

Read upward, policy is inherited from the baseline through box, process and
group scopes to the Supervisor's ceiling. Inheritance is not an opt-out:
supervisor rules are applied at every decision, so a box with a deny-all
baseline cannot suppress a specific supervisor baseline that applies to it.
The box and process scopes add their own rules, but the supervisor ceiling
still wins.

When several groups contain the same member and conflict, the ordering rule is
still open. Group ownership, ACLs and whether a group can replace the folded
box environment are open too. See [open-questions.md](open-questions.md).

## Rules

A rule has a scope (supervisor, group, process or box), a resource selector,
a use action and a discovery action. The selector may be a path, inode, fd,
address range, port, device, syscall or neutral operation, or an instruction.
The resource key format is still open per resource class.

Actions are:

- `ALLOW`: let the host call proceed on the real object. For an allowed device
  or raw mapping, the operation is native passthrough.
- `DENY`: fail the operation with the configured error, without a host side
  effect.
- `KILL`: terminate the offending task.
- `HOOK`: the policy engine observes through the live process endpoint or the
  callback's worker process, then lets the host call proceed if the observer
  does not veto it.
- `EMULATE`: the policy engine invokes a handler through the live process
  endpoint or the callback's worker process and uses its result; the host
  operation is skipped.
- `LOG`: emit an audit event, alone or combined with another action.

`HOOK` is read-only observation. `EMULATE` is read and write. Handler code is
ordinary C supplied by the operator or a task, registered live as a callback.
It runs as the user that created it, not with policy authority. Its compiled
bytes can stay with the registering process or be submitted to the driver
through `/dev/ushield` as a self-contained image for a dedicated worker process
so they outlive that process. Neither path gives it µShield delegation, a
capability record, a driver handle or a supervisor role. Its ordinary host
calls are the creating user's own calls, not guest host authority. A host
effect for the guest is returned to the policy engine as a neutral operation
request, which the policy engine decides and routes normally.

### Callback agents and worker processes

There are two callback execution paths. Neither gives a handler policy
authority, and the driver, not user space, is the authority for retained code
and identity. The full contract is in [callback-agent.md](callback-agent.md).

- **Live callback.** The code stays in the process that registered it. The
  policy engine sends the request directly to that process over a pre-opened
  local IPC endpoint, such as a Unix-domain socket or a shared-memory ring. A
  callback thread or event loop in that process runs the callback under the
  process's existing credentials. No code is copied and no credentials change
  hands. If the process exits or closes the endpoint, the live callback is
  gone; if policy still references it, the action fails closed.
- **Retained callback.** The creator submits the self-contained callback image
  to the driver through `/dev/ushield`. The driver records the hash and a
  snapshot of the submitting task's complete credentials before
  the policy engine can reference the callback. One callback agent serves the
  host; it is not a per-user process, has no user credentials, no `/dev/ushield`
  handle, no µShield delegation and no policy state. The agent forks a fresh,
  dedicated worker process for each retained callback record. The policy engine
  asks the agent to start the worker and forwards the child PID to the driver.
  The driver verifies a fresh direct child of the agent and an unconsumed
  one-shot launch grant for that callback record, then installs the submitted
  child code hash, seals the worker pages and queues the submitting user's full
  credentials. Only
  then may the agent start the callback. The agent may pass serialized
  arguments, receive results and start or stop the worker, but it cannot
  substitute code, change an entry point, modify the worker's pages or choose
  its identity.

A corrupted policy engine cannot invent a UID or callback bytes because the
driver already holds the user's authenticated submission. A corrupted callback
agent can fork children but cannot make the driver credential them for an
unrecorded or mismatched callback, and it cannot rewrite the sealed image of a
worker that exists. The driver is the trust anchor; see
[callback-agent.md](callback-agent.md).

The driver reports a fault, user write, trap, event or request directly to the
policy engine as usual. A cached `ALLOW`, `DENY` or `KILL` is answered by the
policy engine or the task cache without any callback. When the action is `HOOK`
or `EMULATE`, the policy engine sends the request to the live process endpoint
or the callback agent, which relays it to that callback's worker. The request
carries the neutral operation, validated arguments, task identity, read-only
resource metadata and callback identifier.

The worker invokes the callback and returns a result bound to that request,
callback and policy generation. The agent relays it to the policy engine. The
policy engine validates the result and sends the final decision to the host
path. The personality performs the ordinary host call, and the driver performs
only the Ring 0 part. The task may stay parked while the callback runs.
There is no kernel round trip to invoke a callback, no callback in the policy
engine process, and no callback cost on cached allow, deny or kill paths.

## Use and discovery

Every resource has two axes:

- **use**: the operation itself (`run`, `open`, `read`, `write`, `connect`,
  `mount`, `map`);
- **discovery**: what observations report (`stat`, `readdir`/`getdents`,
  `readlink`, `getxattr`, `/proc`, `mountinfo`, device enumeration).

A box that grants use but not discovery leaks the host; a box that hides use
but reports discovery is confusing and can still be probed. Both axes are part
of one decision. Discovery answers are filtered or synthesized on return from
the resolver, so an unlisted lookup meets the baseline even when no host call
is needed to answer it.

| Operation | Use | Discovery |
| :--- | :--- | :--- |
| Share a host directory | allow read/write on the real inode | list it under the box path with the intended owner and mode |
| Expose a port | allow bind/connect | report it in netstat-style reads and /proc/net |
| Hide a path | deny or emulate the use | make stat return ENOENT and drop it from listings |
| Expose a GPU | allow native device use and mappings | report the device with the chosen driver identity |
| Hide a GPU | deny device open and mapping | omit it from device enumeration |

Native passthrough is first class on both axes when the policy allows it. With
no GPU rule, the GPU is hidden and unusable. An `ALLOW` rule can expose the
real GPU natively with full use and discovery, including DMA and direct
mappings. Another rule, hook or emulation handler can hide discovery, deny use
or present a different device. None of those breaks the model: the policy
decides.

## Resource identity and synthesized views

Policy is not limited to allowing or denying an existing object. Because it
owns both use and discovery, and because handlers can synthesize results, the
engine can define what a resource is from the guest's point of view:

- it can add or replace a process descriptor so an fd or handle refers to an
  open host file, a live port or another guest object;
- it can bind a named resource to a host address, such as a resource named
  `db-primary` that resolves to `10.0.3.2`;
- it can route a guest path, such as `/data` or a local-looking path like
  `127.0.0.1`, to a port, a file such as `~/log.txt` or a service on another
  machine;
- it can present different metadata, ownership, modes or a different driver
  identity for the same underlying object.

The guest sees ordinary files, sockets and names. What those names actually
connect to, and what they report, is the policy engine's decision. This is the
same mechanism as discovery synthesis: the neutral operation names the action
and the guest view, and the engine answers with the object and metadata the
policy chooses.

Resource identity is programmatic. A callback can answer what a guest name
means, which host object or socket backs it, and what it should be named. The
personality holds the real host handle; the guest handle may map to it or to a
synthesized object. The same callback surface is what later makes fuzzing and
custom wiring cheap.

## Resolution

At a trap, the frame carries the task, the neutral operation and the resolved
resource. The folded box environment (the squashed delta layers) is the base.
The resolver applies scopes most-authoritative-first:

1. supervisor rules;
2. matching group rules, where a group rule overrides a contradictory process
   or box rule;
3. process rules;
4. box rules;
5. the baseline action for an unlisted resource.

It returns one decision per axis:

- `ALLOW`: proceed with the host call on the real object.
- `DENY` or `KILL`: fail with the configured error or terminate the offender.
- `HOOK`: the policy engine observes through the live process endpoint or the
  callback's worker, then lets the host call proceed.
- `EMULATE`: the policy engine invokes a handler through the live process
  endpoint or the callback's worker, uses its result and skips the host
  kernel.
- `LOG`: stream an audit event, alone or combined.

Rules are compiled into a folded table per policy generation. A task's table is
keyed by policy generation and its group and process memberships, and the
kernel caches only hot entries and the per-task cached policy state. A group or
process change creates a new generation for affected tasks. Stale state is
denied, not reused.

## Sharing across boxes and processes

A share is an ACL grant on a specific resource. Boxes stay separate runtimes.
The grant names the source resource and a recipient: one box or one process.
The resource can be a port or socket, stdin/stdout, a pipe, an fd, a path, a
device, and so on. The grant separates discovery from access. Discovery decides
whether the resource appears in listings and metadata; access decides which
operations are permitted, with explicit rights such as read, write, execute
and map.

Shares can connect box to box, process to process, process to box, process to
host, and box to host. Mutual sharing requires a grant in each direction. A
grant to a box makes the resource part of that box's policy for its tasks; a
grant to a process applies only to that process. Two processes in the same box
can therefore both see the whole box while only one sees and uses a resource in
another box or on the host. Access never extends to siblings or to the rest of
a box unless they are separately granted.

An explicit share and a conflicting deny in the recipient's process, box or
group policy are not ordered yet. Whether the share is an allow grant subject
to that policy or overrides it is an open question.

## Live policy and kernel state

Policy is editable live. The policy engine changes its table, assigns a new
generation and compiles only the hot state the driver needs:

- per-task cached policy state for common allow, deny and kill decisions;
- generation and membership identifiers;
- a minimal positive delegation allowlist for supervisor-granted capabilities.

The kernel validates every cached entry against its own record. An old
generation, a revoked capability, a missing object or a growing request fails
closed. A compiled allow only selects among operations the driver has already
recorded in a capability record; it never creates, widens or retargets a
capability. The policy engine cannot install or change a delegation
capability; that requires a separate supervisor control operation, where the
supervisor is root-equivalent, whose caller the driver authenticates
independently. See
[host-backend.md](host-backend.md) and
[synthetic-kernel.md](synthetic-kernel.md).

## Presets

Presets are data, not engine decisions:

- an **empty** box: no resources, deny baseline;
- a **minimal** box: a small set of host bindings and synthetic views;
- a **transparent** box: allow baseline, host one-to-one view;
- a **host-mirror** box: selected host paths, devices and services;
- a **clone** box: a copied policy and environment with its own runtime.

The supervisor or an owner expands a preset into ordinary layers and rules
that can be edited. Nothing in the policy engine makes a hidden or native
choice on its own.

## Policy invariants

- No policy means no host resource and no host visibility.
- An unlisted operation takes the deny baseline unless an explicit policy
  changes the baseline.
- Every use decision and every discovery decision is made before a host side
  effect or a host answer is returned.
- A policy decision alone never authorizes a privileged kernel operation. The
  driver's capability, object and generation checks also apply.
- No process becomes the policy engine or supervisor by name, argv,
  environment or claim. The policy engine is identified by its executable path,
  and host root is the supervisor for free; every other process needs
  an explicit grant. The driver authenticates the role and still validates
  every request against its own records.
- Bounds, ownership checks, the trap path and fail-closed invalidation are not
  configurable.
