# Cross-OS translation

Translation is an optional layer between an OS personality and the neutral
operation model. It is needed only when the guest OS and host OS are
different. Linux-on-Linux and Windows-on-Windows run their native personality
over their native backend with no translator.

The concrete units are `windows-linux`, `linux-windows` and the other
direction pairs. Each unit is a stateless dispatch module. It sees the box
rootfs and the policy-gated host interface, and after policy it performs the
underlying host operation through that interface on the real object. It owns
no scheduler, memory manager, VFS or network stack, so it is not a kernel.

The translator is dataflow code: it receives a guest operation, a guest
identity and read-only version profiles, and produces zero, one or more neutral
operations or a synthesized result. It owns no process state, makes no policy
decision and has no direct host access.

## Placement in the stack

```
guest task
   |
OS personality          owns guest state: fd or handle table, mappings, waits
   |  ◄──► OS runtime layer   OS/kernel-version page mapping, context, traps
   |
needs translation?
   | no: native personality -> neutral operation
   | yes: translator -> neutral operations
   |
policy engine           decides every operation and discovery answer
   |
host backend driver     direct fault, write, event and decision interface
```

A guest syscall or API call is normalized by the personality first. If the
guest and host OS match, the personality emits neutral operations directly. If
they differ, the translator turns one guest operation into zero or more
neutral operations and a result shape. Policy then evaluates each neutral
operation against the guest identity, the host object and the use and
discovery axes. Only an allowed operation reaches the personality, which
performs the host call on the real object, or the driver for Ring 0 work.

The translator is not the guest kernel. Guest-internal semantics such as
process and thread creation, waits, object handles, registry views and
synthetic device state belong to the synthetic guest kernel and OS
personality. Translation applies only to host-facing operations whose
representation must change across the OS boundary. Where a host object has no
honest equivalent, the translator returns a guest error or no data rather than
inventing host semantics.

The policy engine is not a translator and the translator is not a policy
engine. A translator handler can say "this guest operation needs these host
objects and these lower operations"; it cannot decide that an object is
allowed. Conversely, a policy rule does not contain host syscall numbers.

## Properties

### Pure and stateless across calls

The translator keeps no process, file descriptor, handle, mapping, path or
credential state between calls. All such state belongs to the guest
personality or the synthetic guest kernel. A call receives the state it needs
as input and returns a result and neutral operations. Per-call temporaries are
allowed. Shared code, immutable dispatch tables and version/capability
profiles are allowed because they are read-only.

The state gap is real. Linux `openat` returns an fd that later operations read;
Windows `NtCreateFile` returns a handle with access rights and object
attributes that later calls use. The personality owns that table and passes
the relevant object identity into the translator. A second call reconstructs
what it needs from the passed state; it never looks up a translator-global
table left over from the first call.

### Sidecar compatibility data

A guest concept may have no direct host equivalent. The personality records the
extra information as hidden sidecar data in the `.box`, and the translator
reads it only when the affected resource is used. Examples are Windows object
metadata on Linux or Linux ownership and mount metadata on Windows. Sidecars
are data, not a second kernel. They live in `internal/` and are never visible
to the guest.

### One dispatch slot per operation, handler bodies

Each guest operation has one dispatch slot whose handler is a function, not a
single key-value mapping. The handler body can:

- validate guest arguments and return a guest error without a host call;
- issue zero, one or many lower neutral operations;
- combine their results into one guest result;
- use a fixed per-call frame for temporary descriptors and intermediate data;
- ask the policy-gated host interface for a name lookup or metadata read only
  after the policy allows that lookup.

A single guest call may therefore split, merge or complete without a host
operation. For example, a Windows create with a synthetic namespace can be
answered from the box view, while a mapped Linux `openat` checks a policy
share and opens the host file through the allowed host interface.

There is no reverse translation table. Two directions have separate dispatch
and handler bodies:

- **guest to host**: normalizes a foreign guest operation for the host
  backend;
- **host to guest**: turns a host event, completion, metadata item or error
  into the guest's event, handle or status model.

A reverse lookup cannot be recovered safely from a forward handler: the same
host operation can correspond to several guest operations with different
semantics, and the inverse needs its own validation, rights and error mapping.

### Neutral operations, not Linux syscalls

The translator targets the neutral operation model, not a Linux syscall table
with extra names. If the translator emitted Linux syscall numbers, Windows
object identity, access masks, handles, registry keys, named objects and
device discovery would be flattened into Linux concepts before policy could
see them. A Windows-only policy rule could then not distinguish two guest
operations that happen to share a Linux fallback, and a Linux-only policy
could not describe a Windows backend.

A neutral operation names the action, its resource class, the guest identity
and the concrete target object or a lookup request. Policy can then match on
the guest view and the host object independently. Version profiles and
capability flags describe differences between guest builds and host builds.

### No direct host side effects before policy

The translator has no driver handle, no raw syscall instruction and no
unmediated host interface. It receives a capability-checked call interface,
and even then only the policy engine decides a call before the personality
performs the effect. The translator itself performs no host side effect before
policy and no host side effect at all outside an allowed operation.

This is the same boundary as the synthetic kernel: guest code, an OS
personality and a compromised translator must not be able to turn one bug
into an arbitrary host-kernel or host-process operation. The path-identified
policy engine is separate. Memory corruption in a translator can produce wrong
neutral requests, but policy and the driver's independent role, capability and
object checks still bound what those requests can do.

## Version profiles

Guest and host ABIs vary more than a single syscall table shows:

- Windows system service numbers change across Windows builds; the guest
  personality normalizes the guest build's numbers before translation.
- Linux syscall numbers and meanings vary by architecture and kernel version;
  the Linux personality uses an architecture and version profile.
- Error codes, status values, open flags, access masks, file metadata,
  timestamp resolution, case sensitivity and ownership differ between models.
- Threads, signals or structured exceptions, waits, async I/O and object
  lifetime rules differ even when a call has the same English name.

Profiles describe these differences as data plus optional capability flags.
A missing capability is a normal fallback path or a guest error, not an
unchecked host call. A capability profile is evidence about an ABI, not proof
that a particular host build implements every behavior; the backend also
checks what it actually supports.

## Cross-OS execution modes

| Guest | Host | Personality | Translator unit | Backend |
| :--- | :--- | :--- | :--- | :--- |
| Linux | Linux | Linux | none | Linux |
| Windows | Windows | Windows | none | Windows |
| Windows | Linux | Windows | `windows-linux` | Linux |
| Linux | Windows | Linux | `linux-windows` | Windows, later |

Windows-on-Windows is the strongest Windows case and requires no translator.
Windows-on-Linux is the first cross-OS target because the Linux kernel backend
can be developed first, while Linux-on-Windows needs the Windows backend and a
Linux-to-NT direction. Same-architecture x86-64 comes first; an ARM64 backend
has the same neutral model, while cross-architecture execution needs a
separate emulator.

WSL is not this translator. WSL1 is a closed Windows kernel translation layer
with no public user-space translation API. WSL2 is a real Linux VM under
Hyper-V. Neither can be asked to translate one guest call against a µShield
candidate task under a µShield policy. See [architecture.md](architecture.md)
for the WSL decision and sources.

## Guest kernel boundary

A cross-OS guest can run real kernel code without patching it. A Linux kernel
module loads into a Linux synthetic kernel on a foreign host, and a Windows
driver loads into a Windows synthetic kernel on Linux; each keeps speaking its
own kernel ABI. The OS personality and translator map the module's host-facing
kernel calls onto the neutral operation model, and every such operation is
policy-checked like a user operation before the personality performs it.

The module does not get a direct host kernel ABI pointer. It gets the host
resources its policy grants, up to the entire host as if it were running
outside. A host-wide grant is an explicit policy exposure, not a bypass of the
operation, capability, object and generation checks. This keeps the layer
honest: the translator maps the module's ABI calls, not arbitrary host kernel
function calls, and it cannot turn a cross-OS kernel module into an
unmediated host kernel escape.

## Scope and limits

Cross-OS translation is not a full Win32 or POSIX userland.

- A Windows-on-Linux milestone starts with a console subset: file and directory
  operations, process and thread creation, waits, synchronization, memory
  mappings, time, environment and selected system information.
- GUI, COM, the Windows registry model, services, driver stacks and full
  `win32k` semantics are separate personality and view work. The neutral model
  has to be designed for them where policy needs to observe or route them, but
  the translator does not provide them by itself.
- A Linux personality on Windows needs procfs, signals, fork/exec semantics,
  mounts and ownership views mapped or synthesized by the personality. The
  NT backend does not natively provide those Linux views.
- Device and GPU passthrough need an explicit host capability even when the
  translator maps the guest API. A Windows device call is not a Linux ioctl by
  another name, and a neutral device operation must name the concrete device
  object the capability permits.

## Invariants

- A translator never owns guest state between calls.
- One guest operation has one dispatch slot with a handler function; a handler
  may lower to zero, one or many neutral operations.
- Forward and reverse translation are separate code paths.
- The neutral operation model is shared by policy and backend, not a Linux
  syscall table.
- Every host-visible effect is decided by policy before it happens.
- The translator has no driver handle, no raw syscall path and no unmediated
  host access.
- Version and capability profiles describe ABI differences; they do not grant
  policy or host-kernel authority.
