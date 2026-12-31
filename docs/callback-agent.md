# Callback agent and per-callback workers

A user callback is ordinary C supplied by a user. It has no policy authority
and runs as its creator. There are two execution paths:

- a **live callback** stays in the process that registered it and is invoked
  there over Ring 3 IPC under that process's existing credentials;
- a **retained callback** has its code placed in its own worker process by
  userspace, while the kernel stores only an 8-byte code hash, the owner
  credential snapshot and the one-shot launch state.

One callback agent serves the whole host. It does not hold user credentials
and there is no account or agent process per user. The driver is the authority
for the callback hash, the owner's credentials and the one-time launch that
turns a fresh worker into the owner's process. Policy-engine and agent
compromise must not be able to invent either the code or the identity.

The hash is only the first 8 bytes of SHA256. A theoretical collision between
submitted callback code and shellcode is accepted as a tiny, documented
weakness because the code itself stays in userspace and the hash is not the
only check.

## Roles

The **user** is the submitting task. It registers the callback hash and the
callback identifier with the driver through `/dev/ushield`. The driver
authenticates the caller from the kernel's task credentials, not from a
user-space claim, and snapshots the caller's complete credentials.

The **driver** owns an independent callback record. It holds the callback ID,
the 8-byte code hash, the credential snapshot and the one-shot launch state. It
does not store the image bytes. At launch it hashes the code already placed in
the fresh child, verifies the parent path, seals the code pages
read-only/executable and queues the owner credential snapshot for the child as
task_work.

The **policy engine** decides when a retained callback is selected for a
`HOOK` or `EMULATE` action. It may reference a driver callback record by ID and
send a neutral invocation request. It is identified by its executable path,
not by a name or a claim; exactly one policy-engine connection is accepted, the
path only selects the message endpoint, and the kernel trusts nobody. It cannot
create a record for another user, supply the credentials to install, replace the
image or choose its own UID.

The **callback agent** is one least-privilege host Ring 3 service process,
recognized by its path. It has no `/dev/ushield` handle, no µShield
delegation, no policy state and no user credentials. It forks a dedicated
worker for each retained callback and relays start, invocation arguments and
results over a control channel. The driver also grants it a worker-bound kill
permission, so it can terminate that exact worker directly. It never turns its
own identity into a user identity.

A **callback worker** is one fresh process per retained callback record. It is
never shared between callback records, images, versions, users or UIDs. It
begins as a fresh child of the agent, the client places the code in it without
letting it execute, and the driver verifies the hash before sealing the code
pages and allowing the agent to start it. A new image or callback registration
gets a new worker; changing bytes in place is not a callback update.

## Submission and launch

1. User A registers the callback hash and identifier with `/dev/ushield`. The
   driver snapshots A's complete credentials and creates the record before the
   policy engine may reference it. The image bytes remain in userspace.
2. The policy engine may activate and select the callback. It can name the
   driver record and choose arguments, but it cannot alter the hash, the owner
   credentials or the callback ID.
3. When user A's callback needs a worker, the agent forks a fresh child and the
   client places the code in its address space without running it. The agent
   reports `(child_pid, child_start_time, callback_id, code_addr, code_len)` to
   the policy engine, which forwards the tuple to the driver. The agent has no
   driver handle.
4. The driver checks its own record: the request comes from a recognized
   policy-engine connection, the callback record is active, this is a fresh
   direct child of the recognized callback agent, its parent path matches, the
   code hash in the child matches the record, and no launch grant has been
   consumed. It seals the code pages read-only/executable and queues the owner
   credential snapshot as task_work for the child; the child commits it on its
   return to user mode. The driver records the one-shot launch and grants the
   agent a kill-only permission bound to that worker.
5. Only after the driver reports success may the agent send the first
   invocation. The agent can start invocations, pass serialized arguments and
   read results over the control channel. When finished or on a timeout it can
   stop the worker through the narrow callback-stop ioctl; the kernel checks
   the caller path and sends SIGKILL to this specific worker only. The agent
   cannot ptrace, write memory, remap, change page permissions or load
   different code into the worker, and the stop permission does not let it
   signal any other user process.

There is one live worker per callback record. A failed launch, revoked callback
or dead worker leaves no credentialed process behind; a new launch needs a new
driver-authorized worker.

## Image and call contract

A retained callback is a complete, self-contained image: position-independent
code and read-only data, with no unresolved host symbols, no dynamic loader
and no dependency on mutable callback-agent memory. Everything the function
calls must be linked or inlined into the image, or use the host ABI that the
user may already call as itself. The image header declares its ABI version,
architecture, segment sizes, entry table and callback identifiers.

The entry ABI receives a versioned call descriptor containing the callback ID,
the action kind (`HOOK` or `EMULATE`), the neutral operation, task identity,
read-only resource metadata and copied argument data. It returns a result
descriptor with a verdict, error/result fields and any output buffer. No raw
policy-engine or driver pointer crosses the boundary; arguments are copied into
worker-owned memory. One image may expose several entries, or one dispatcher
entry may receive the callback ID and call descriptor so a user can implement
related callbacks in one function and dispatch on the identifier.

The driver-derived code mapping is executable and read-only, with no writable
alias. Data pages are writable and non-executable. The callback agent cannot
change the entry point, add relocations, supply code after launch or write the
worker's code pages. The agent controls only start, invocation selection
among the submitted entries, argument/result transfer and direct termination
under the worker-bound kill permission.

## Credentials and isolation

The credential snapshot covers the full submitting identity, not just a UID:
real, effective, saved and filesystem UIDs and GIDs, supplementary groups,
capability sets, securebits and applicable security labels or namespace
identity. The worker receives a literal copy of that snapshot, with no added
rights. A callback from an ordinary user gets no root capability; a root or
capability-bearing submitter's callback gets exactly that same authority and
no more.

The driver seals the worker against its parent and against policy userspace:
the agent and policy engine cannot read or write its memory through ptrace,
`process_vm_writev`, `/proc/<pid>/mem`, mapping calls or page-table changes.
The control channel exists only for start, invocation and result transfer, and
the driver-granted kill-only permission exists only so the agent can terminate
that worker directly. The worker has no driver handle, no µShield delegation,
no policy state and no role in the policy decision. Its ordinary host calls are
the submitting user's own calls. A host effect meant for a guest is returned as
a neutral callback result to the policy engine, which still applies policy and
capability checks before the personality performs it.

## Invocation

The driver still handles faults, writes, traps and events and reports them
directly to the policy engine. A cached `ALLOW`, `DENY` or `KILL` never pays
for a callback. For `HOOK` or `EMULATE`, the policy engine sends the callback
record ID, request ID, neutral operation, validated arguments, task identity
and read-only resource metadata to the callback agent over Ring 3 IPC. The
agent selects the dedicated worker for that callback and sends the invocation
over the control channel.

The worker runs its immutable entry as the submitting user and returns a
result bound to the request, callback record and policy generation. The agent
relays the result to the policy engine. The policy engine validates it and
sends the final decision to the host path. The personality performs the ordinary
host call, and the driver performs only the Ring 0 part. The task may stay
parked while the callback runs. There is no kernel round trip to
invoke a callback and no callback runs in the policy engine or the host driver.
A missing worker, failed launch, dead process, revoked callback or stale
generation fails closed.

## Why corruption does not become privilege

This is defense in depth against µShield's own user space. Zero trust applies
to every component here; the one deliberate exception is root and supervisor,
which are the same authority:

- Neither role comes from a name or a claim. The policy engine and callback
  agent are identified by their executable paths, with the paths
  controlled by root and the ushield user. A process that merely claims to be
  µShield has no authority; a second process cannot become a second endpoint.
  The kernel module trusts nobody, not even the userspace µShield process. Host
  root can always replace a trusted path, or patch the module itself; that is
  the deliberate root-recovery door, not a user-space path.
- A compromised policy engine cannot create a callback record in another
  user's name or change a submitted image. The driver already saw the
  authenticated user's request and holds the owner credentials and bytes. The
  policy engine can only select an existing record and forward arguments, and
  the driver's separate capability allowlist still checks every host effect.
- A compromised callback agent can fork children, but the driver refuses to
  credential any child that is not a fresh child of the recognized agent for an
  active driver record with an unconsumed grant. The agent cannot supply a UID,
  code or a second identity. Once a worker exists, its image is sealed, so the
  agent can start, directly terminate and pass arguments to it, but cannot
  replace its code or edit its pages.
- If the policy engine and callback agent are compromised together, the worst
  case is still execution of the exact code the submitting user supplied, under
  that user's own complete credentials, in a dedicated process. A corrupt user
  space still cannot mint a different UID, substitute different bytes or write
  the sealed worker's pages. The kernel driver remains the trust anchor.

A memory bug in a callback worker is confined to the submitting user's own
authority, and the worker has no driver handle or policy state to widen it.
