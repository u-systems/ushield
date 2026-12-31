# Synthetic kernel

"Kernelspace" inside a box means a synthetic kernel privilege level, not the
host CPU's ring 0. The synthetic kernel and the kernel code it hosts run in
host Ring 3 on the same CPU as the box's user tasks. They have a synthetic
kernel identity, not host privilege. Every host-facing operation still goes
through policy and the host backend.

This is the layer that lets a box contain a real kernel ABI, real kernel code
and its own process table without booting a VM. It is not a second machine:
there is no vCPU, VMCS, guest page table, vmexit or device model. It is also
not a toy ABI that only accepts specially written code.

## Real kernel code, unmodified

A real Linux kernel module can be loaded into a Linux synthetic kernel without
patching the module. A real Windows driver can be loaded into a Windows
synthetic kernel without patching the driver. Source or binary, the module or
driver sees the kernel symbols, data structures and services it was built
against. The OS personality and synthetic kernel provide that ABI, and the
module or driver runs in host Ring 3 with synthetic kernel identity.

This applies across hosts too. A Linux kernel module runs in a Linux synthetic
kernel on a Linux host, or through the OS personality and optional translator
on another host. A Windows driver runs in a Windows synthetic kernel on
Windows, or through the translator on Linux. The module keeps speaking its own
kernel ABI; the translator maps its host-facing kernel calls onto the neutral
operation model, and after policy the personality performs the ordinary host
operation on the real host object. The host backend performs only the effects
that need Ring 0.

The guest module is not the host backend driver. The host backend is µShield's
small privileged mechanism in the host kernel. The guest module is ordinary
unmodified kernel code inside the box, running at CPL3. Its privileged or
host-facing calls fault or enter the synthetic kernel interface; they do not
gain host ring 0.

## What the synthetic kernel can do

The synthetic kernel gives synthetic kernel code the box's kernel
permissions:

- all memory of its box;
- the box's process and task table;
- creation, stopping and inspection of box tasks;
- the box's synthetic devices, interrupts and clocks;
- box-local kernel objects and the other modules of the same box;
- loading and binding real kernel modules or drivers built for the box's
  kernel ABI.

These operations act on box state. A page table write, an interrupt disable, a
privileged instruction or a device access that would affect the host faults
because the CPU is in Ring 3. The synthetic kernel and architecture handler
emulate the operation against box state or route it through policy and the
personality, with the host backend used only for Ring 0 effects.

## Access is a policy decision, not a ring limit

From the module's point of view, the box is its machine. Depending on policy,
the same module can also reach the entire host as if it were running outside:

- with box-only grants, it sees and controls its box, its box memory, its box
  tasks and its synthetic devices;
- with host grants, it can be given host memory, host files and sockets, host
  processes or kernel services, raw device mappings, DMA or a GPU, through the
  policy-gated backend;
- with a host-wide policy grant, it can behave as if it were running outside
  on the host for every operation the policy exposes, while still executing in
  Ring 3 and leaving the host backend in control of host ring 0 effects.

The policy can be narrow, broad or empty. An empty box denies host access by
default. An explicit rule can allow all of it, including native passthrough,
with full use and discovery. This is not a contradiction: Ring 3 says the
module cannot directly write host page tables or disable host interrupts; it
does not say the module is permanently confined to a toy world. Host effects
happen through policy-approved host calls on real objects, with the backend for
Ring 0 work, even when the grant covers the whole host.

A real module that touches memory, devices or kernel API calls which the box's
synthetic kernel does not expose fails those calls normally. The policy and
ABI decide what is present; the module does not need to know it is in Ring 3.

## Box-local execution

User and kernel code of a box can share one runtime address space with kernel
pages marked as policy objects; transitions call the OS runtime layer beside
the OS personality. If hardware page isolation between the box's user tasks
and its kernel is wanted, there are two options:

- the kernel runs in a separate address space and a transition costs a page
  table switch;
- MPK domains keep user and kernel pages in one map and switch domains on a
  transition, where the CPU supports it.

The synthetic kernel's interrupts are injected by the runtime at timer ticks or
other safe points reached through the synthetic kernel interface. Its devices
are the box's view of files, sockets, devices and synthetic time. Its
scheduling semantics come from the box's OS personality and map onto the
neutral scheduler's weights.

## Host access is off by default

A box with no host delegation cannot reach the host kernel. Its synthetic
kernel can load modules, create and manage box tasks and touch box state, but
its requests for host memory, host devices, host kernel services or host
syscalls are denied.

Host access is not an engine default. It requires a delegation capability
installed by the supervisor, which is the host root under another name. The
supervisor role is root-equivalent: root holds it for free so it cannot lock
itself out, and a non-root process obtains it only through policy, currently a
password. The capability is box-scoped and names what may be used. A rule that
allows a guest operation does not by itself create host-kernel authority; the
driver must have a matching capability record as well.

A capability can be narrow or host-wide, depending on what the supervisor
explicitly installs:

- the box or task allowed to use it;
- the operation class and a fixed operation identifier, or a host-wide grant
  covering an operation set;
- the permitted host object or object handle, or a host-scoped object rule;
- the permitted rights and maximum transfer size;
- the policy generation and an expiry or revocation marker;
- the backend that will execute it.

Examples of a capability are "this box may use this GPU through this driver",
"this task may read this host descriptor", "this synthetic driver may call
this allowlisted host call", or a supervisor-created host-wide grant for a
dedicated test box. A capability never grants a raw function pointer or an
unvalidated raw syscall number. Even a host-wide grant is still checked by the
driver against the operation, object, rights, generation and expiry, and every
operation is still subject to policy.

## The policy to driver path

The policy engine is Ring 3. It decides normally and compiles only hot state
for the driver. When a decision needs a privileged host operation, the driver
is the enforcing party. The driver talks directly to the policy engine. Handler
calls go over Ring 3 IPC: a live callback is invoked in the registering process,
while copied callback code runs in its own worker process forked by the one
callback agent. The driver records
the user's original `/dev/ushield` code submission and full credentials, then
verifies the child code hash, seals the code pages and queues that credential
snapshot into a fresh agent child on a one-shot launch; the agent has no user
credentials, no µShield delegation
and no driver handle, and after launch it can only start, invoke and terminate
that worker. The driver also grants the agent a kill-only permission bound to
the specific worker so it can terminate it directly without another driver
round trip. The interface has two directions:

- **driver to policy:** a trap, fault, user write, syscall, debug event,
  timer event or request status that needs a decision or a handler;
- **policy to driver:** a decision for a pending event or compiled policy state
  that the driver validates against its own records.

A request uses a fixed, allowlisted operation identifier and fixed ABI structs.
There are no raw host pointers, no function pointers and no raw syscall
numbers crossing the boundary. Scalar arguments and validated guest buffers
or capability handles describe the operation. Lengths and offsets are checked
against the caller's address space. The driver records which task and
generation issued the request.

The driver owns the capability table. A policy-engine message cannot install,
change, widen or revoke a capability. Only a separate supervisor-authenticated
control operation can do that, and the driver checks that role itself. The
policy engine is identified by its executable path, not by a token or session:
the path is owned by the ushield user and writable only by that user, and root
can change it. Exactly one policy-engine connection is accepted; there is no
instance list or PID selection. An impostor that connects first can only block
the endpoint, not gain authority, and root can evict it and record an IOC. The
kernel module trusts nobody, not even the userspace µShield process; every
message is validated against the driver's own task, box, object, rights, size,
generation and expiry records. A process that merely claims to be µShield has
no authority. The policy process is not the kernel module and not the
translator; a compromised translator or guest personality has no driver handle
at all.

## Failure model

The boundary assumes ordinary memory bugs in untrusted or less trusted code
can happen. It does not assume the policy process is perfect.

- A new box has no host capability.
- The policy engine cannot enlarge its own kernel allowlist or install,
  change or revoke a delegation capability; those require separate supervisor
  or host-root authentication.
- No process becomes the policy engine, supervisor or callback agent by name,
  argv, environment or user-space claim. The policy engine is identified by its
  executable path, the path is controlled by root and the ushield user, exactly
  one connection is accepted, and the driver still validates every request
  against its own records.
- The driver validates every request against its own record of task, box,
  operation, object, rights, size, generation and expiry.
- A retained callback worker is created only from a user's authenticated
  callback submission: the driver verifies the child code hash, seals the
  code pages against memory or code changes, queues the full user credentials
  and gives the
  agent only start, invocation and a worker-bound kill permission. A
  compromised policy engine or agent cannot invent a UID or replace the image.
- A decision binds to the specific object and operation; there is no reusable
  "allow" that another task or object can spend.
- An allowed object is represented by a handle or typed capability, not by a
  raw address or arbitrary identifier.
- Revocation marks the record and pending requests fail closed. Stale
  generation, missing capability or a desynchronized task state denies the
  operation, freezes or kills the task, and never falls back to an old allow.
- The driver checks page permissions and address-space ownership again, even
  if policy approved the operation.
- Every allowed privileged operation and every denied privileged request is
  auditable.

A host-wide policy grant is an explicit exposure of the host to that box; it
does not weaken these checks. A driver or kernel memory corruption remains a
host compromise. The design goal is narrower and concrete: guest memory
corruption, a faulty module, a faulty translator, or a compromised policy
evaluator must not become an arbitrary host-kernel escape outside the
capability records and page permissions.

## Cost

For a real module or driver loaded into the synthetic kernel, box-local
privileged operations enter the synthetic kernel interface or the policy
engine path, so the common cost is close to the user-only base: native
instructions execute directly, and the policy engine is consulted only at
hardware events or kernel interface calls. A
kernel/user split can add a page-table switch or an MPK switch, both cheaper
than a vmexit. An allowed host call adds the policy decision and the backend
operation. A denied host call pays only the decision and the failure path.

A module or driver does not need a second compiled form: it runs the code it
was built with and speaks the ABI the synthetic kernel exposes. A full
unmodified OS kernel image is a larger problem than a module; it needs a
matching OS personality and boot environment or an external VM, and that is
outside the synthetic kernel's module/driver path.
