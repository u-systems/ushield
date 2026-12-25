<div align="center">

# µShield

**A synthetic kernel emulator and hot-patchable sandbox.**

A thin Ring 0 policy plane between an untrusted workload and the real kernel.

<sub>C11 · Linux 6.x · module GPL-2.0 · daemon MIT · WIP</sub>

No guest kernel. No hypervisor. No runtime stack. Just the hardware MMU as the
memory firewall and a native fast path, with live Ring 3 control when you want it.

[Why](#why-µshield) · [Architecture](#architecture) · [Privilege Model](#privilege--isolation-model) · [Model](#the-model) · [Runtime](#runtime-capabilities--ring-3-primitives) · [Using It](#using-it) · [Development Log](#development-log)

</div>

<p align="center">
  <img src="examples/terminal.svg" alt="Building, loading, testing and unloading uShield" width="760">
</p>

> **Note:** Starting with v0.4, AI assistance is used to accelerate iteration;
> every change is still designed, reviewed, tested, and benchmarked to the same
> standard.

---

## Why µShield

Modern workload isolation forces an uncomfortable compromise between speed, footprint, and security. In practice, every mainstream architecture asks you to pick two and sacrifice the third, usually by stacking more software between your code and the hardware.

### The Problem with Existing Boundaries

Containers give you near-native speed and a tiny footprint because they do not virtualize anything at all. Docker and containerd combine Linux namespaces, cgroups, seccomp filters, and LSMs to restrict what a process can see, while still pointing its entire syscall surface directly at the host kernel. That design creates three structural weaknesses:

- **The host kernel is the security wall.** A single vulnerability in any reachable syscall, filesystem driver, or subsystem like `io_uring` becomes a direct container escape. Your isolation is only as strong as the least-audited code path in the host kernel.
- **The runtime itself is a privileged attack surface.** Components like `runc`, containerd, shims, CNI plugins, and OCI hooks run with elevated privileges on the host, adding thousands of lines of code that carry their own CVE history.
- **Sharing is coarse and inflexible.** Namespaces are largely all-or-nothing boundaries. Exposing a single host socket to a container or wiring two sandboxes together without widening the attack surface requires awkward workarounds.

When container isolation is not strong enough, teams turn to userspace kernels or virtual machines. gVisor intercepts every syscall and reimplements a Linux kernel in userspace, trading away native speed for a massive Go codebase. Firecracker and QEMU provide a strong hypervisor boundary, but you pay for it by booting a full guest kernel and relying on complex virtualized device models where a single emulation bug breaks containment.

### Starting from First Principles

To escape that trade-off, µShield starts from a simple observation about what an untrusted program actually does while it runs. Over 99% of a process's execution consists of reading and writing its own memory, running instructions on the CPU, and interacting with resources it was already granted.

Instead of reimplementing memory isolation in software or trapping every operation in userspace, µShield lets the silicon enforce the fast path:

1. **The CPU's MMU is already a hardware memory firewall.** On every single memory load, store, and instruction fetch, the processor's Memory Management Unit checks page-table permissions automatically. Rather than building a software translation layer, µShield simply programs those page permissions directly and marks every memory region the workload is not allowed to touch as inaccessible. Valid accesses run natively on bare metal with zero interception and zero overhead. The moment a target touches a forbidden page, the hardware raises a fault straight into Ring 0, where µShield decides whether to kill, pause, log, or synthesize a reply.
2. **Only boundary-moving syscalls need mediation.** The vast majority of Linux syscalls cannot alter page mappings or cross privilege boundaries. Intercepting all 400+ syscalls wastes CPU cycles and bloats the trusted computing base. µShield uses an allow-by-default syscall gate that mediates only the narrow set of operations capable of moving the firewall or escaping containment (`mmap`, `mprotect`, `mremap`, `ptrace`, `process_vm_*`, `userfaultfd`, `io_uring`, `bpf`, `keyctl`, `mount`, device `mmap`, `/proc/self/mem`, `execve`, and `fork`/`clone`), along with any additional syscalls an operator blacklists live at runtime. Everything else passes straight through to the host kernel at native speed.

Because µShield builds no translation layer and installs no privileged shim in the access path, this design introduces zero new attack surface to the workload itself. From inside the box, the only boundary, and the one that is always present, is the MMU itself. Bypassing page-table enforcement means breaking the silicon, not µShield. In case one does surface, do not hesitate to reach out: tralsesec@gmail.com:0x6356373DAFD25E17.

### What This Unlocks

- **Microseconds to start, kilobytes of state.** There is no guest kernel to boot, no container daemon hierarchy, and a trusted computing base of a few thousand lines of C11.
- **A drastically smaller attack surface.** Risky host kernel subsystems are denied or emulated in Ring 0 before they ever reach vulnerable host code paths.
- **Granular resource sharing without virtual bridges.** Grant a sandbox access to a single host socket, expose one sandbox service to the host, or connect two sandboxes directly as a live policy rule.
- **gVisor-style virtualization and Frida-style control at Ring 0 speed.** Inspect, trap, and rewrite syscall and resource behavior live from ordinary Ring 3 C functions, without rebuilding the kernel, unloading the module, or restarting the workload.

---

## Architecture

µShield enforces a strict separation between unprivileged API surfaces, the privileged supervisor, ordinary self-containing processes, and the Ring 0 kernel module:

```text
  USERSPACE (Ring 3)
  ┌───────────────────────────┐       ┌──────────────────────────────────┐
  │ ushieldd-http             │       │ ushieldd-core (Supervisor)       │
  │ • Unprivileged, sealed    │       │ • Holds supervisor_pid           │
  │ • REST API / Web UI       │◄─────►│ • Global /dev/ushield control    │
  │ • Zero /dev/ushield access│  IPC  │ • Runs Ring-3 HOOK/EMULATE code  │
  └───────────────────────────┘(unix) └───────┬──────────────▲───────────┘
                                              │              │
  ┌───────────────────────────────────┐       │ ioctl()      │ Upcall Loop
  │ Any User / Process / Python SDK   │       │ + mmap()     │ (ushield_hook_ctx)
  │ • Direct /dev/ushield UAPI        ├───┐   │ ring         │
  │ • Self-containment (seal)         │   │   │              │
  │ • Scoped to own boxes only        │   │   │              │
  └───────────────────────────────────┘   │   │              │
                                          ▼   ▼              │
  ════════════════════════════════════ /dev/ushield ═════════╪══════════════
  KERNELSPACE (ushield.ko - Ring 0)                          │
  ┌──────────────────────────────────────────────────────────┴───────────┐
  │ 1. Privilege & Ownership Gate (Supervisor vs. Owner vs. Shared ACL)  │
  │ 2. Layered Environment:  Base ─► Δ Mounts ─► Δ Env ─► Live Rules     │
  │ 3. Hardware & Syscall Enforcement:                                   │
  │    • MMU Page Firewall (native fast path; faults trap to Ring 0)     │
  │    • Syscall & Resource Gate:                                        │
  │        ALLOW   ─► pass natively to Host Linux Kernel                 │
  │        DENY    ─► block immediately (SIGKILL or override_errno)      │
  │        HOOK    ─► upcall to Ring 3 observer, then execute kernel     │
  │        EMULATE ─► upcall to Ring 3 synthesizer, skip host kernel     │
  │        LOG     ─► append nanosecond event to lock-free mmap ring     │
  └───────────────────────────────────────┬──────────────────────────────┘
                                          │ traps & enforces
                                          ▼
                         ┌─────────────────────────────────┐
                         │ Target Workload (Ring 3, Sealed)│
                         └─────────────────────────────────┘
```

In userspace, `ushieldd-http` drops privileges, closes `/dev/ushield`, and seals itself at startup, talking to `ushieldd-core` exclusively over an anonymous `AF_UNIX` `socketpair`. Even a full compromise of the external HTTP layer cannot issue `ioctl` commands to `ushield.ko`. Meanwhile, `ushieldd-core` acts as the single supervisor, consuming the lock-free `mmap` telemetry stream and executing synchronous Ring 3 upcall handlers whenever a rule triggers `HOOK` or `EMULATE`.

---

## Privilege & Isolation Model

µShield is built on a single-supervisor, owner-first, ACL-granular access model.

### The Supervisor

Exactly one process holds the role of Supervisor (`supervisor_pid`). A root process claims it with `USHIELD_IOC_REGISTER_SUPERVISOR` and releases it with `USHIELD_IOC_UNREGISTER_SUPERVISOR`, and only one live Supervisor may hold the role at a time. The Supervisor can read, change, and write everything in the system: it sees every box, process, delta layer, rule, ACL entry and telemetry event, can mutate any object, register or remove any target, and sets the global policy that governs what everyone else may do.

### The Owner

Whoever creates a resource owns it, and an owner always has full access to what it owns. Creating a resource never requires being the Supervisor: any process, including a low-privileged user, may create a box, seal itself into it, and start processes, provided the Supervisor's rules allow creation. By default a principal can only see and touch the boxes and processes it owns; everything else is invisible and unreachable. Principals that share an owner identity (for example, two processes of the same user) share ownership by design.

### ACLs: granular sharing

An owner, or the Supervisor, can grant or strip other principals explicit access to owned objects through ACL entries. Each entry names a principal (a uid or a pid) and a 32-bit permission mask, so sharing is enforced at the bit level:

- Data and domains: `READ`, `WRITE`, `EXEC`, `FS`, `NET`, `ENV`, `PROC`, `MGMT`.
- Object verbs: `VIEW`, `CONFIGURE`, `START`, `STOP`, `PAUSE`, `DUMP`, `DELETE`, `SHARE`.

Convenience presets package the common cases without hiding the bits underneath:

| Preset | Expands to |
| --- | --- |
| `OBSERVER` | `VIEW \| READ \| DUMP` |
| `OPERATOR` | `OBSERVER \| START \| STOP \| PAUSE \| WRITE` |
| `ADMIN` | `OPERATOR \| CONFIGURE \| DELETE \| SHARE \| MGMT \| FS \| NET \| ENV \| PROC \| EXEC` |

### Supervisor rules

The Supervisor defines what non-supervisors may create and do: create boxes, register target binaries, seal and start processes, and hand out ACL entries. That policy is the gate that turns "a low-privileged user can spin up a box" into a controlled decision rather than a hard-coded permission.

### Supervisor password (optional)

Root is always a valid supervisor and the recovery path, so a lost password can never lock the box. For non-root operation the supervisor may set a password: only a salted **PBKDF2-HMAC-SHA256** (100,000 rounds) is stored, in a root-only file (`/etc/ushield/ushield.conf`, mode `0600`); the plaintext is never written, and the comparison is constant-time. `REGISTER_SUPERVISOR` accepts a non-root process only if the password matches.

Changing the password is itself a privilege. By default only **root** may do it. A root or current supervisor can grant `PASSWD` to a specific principal (or `*`) through the supervisor-role ACL (one `USHIELD_IOC_ACL` call with `USHIELD_ACL_TARGET_SUPERVISOR`), after which that principal, once it is a supervisor, may rotate the password too. Root owns the role and always holds every right, so by default **root > user-supervisor**; granting `PASSWD` (or more) makes a user-supervisor equivalent.

The CLI (`ushieldd --set-password`) runs as root, so it can set or rotate the password **without becoming the supervisor**: it takes the password, hashes it correctly, and writes the salt+hash to the root-only config. A programmatic (non-CLI) caller, by contrast, must already be a supervisor (root, or a supervisor holding `PASSWD`). Pinning the supervisor to one specific binary (so a non-root supervisor needs no password at all) is planned; see the roadmap.

---

## The Model

Every policy, environment, and runtime event in µShield maps to a small, composable tree that serializes cleanly to JSON and can be manipulated live from userspace:

| Concept | Role in the System |
| :--- | :--- |
| **Base layer** | The starting filesystem and host visibility profile for an environment: `EMPTY` (nothing shared, processes inside are mutually isolated), `MINIMAL` (a minimal runtime for dynamically linked programs), `CLONE` (a mediated 1:1 mirror of the host), or `HOST` (a 1:1 mirror that may reach everything unless a rule prohibits it). |
| **Delta layer** | A stackable, non-destructive modification pushed on top of a base layer (mount masks, overlays, environment filters). Deltas accumulate in order. |
| **Box** | A scope, and the only isolation object in the model. A box is a named set of principals and processes that may interact freely with one another while staying isolated from everything outside by default, so arbitrary programs run together safely; it can expose a service to another box (say `0.0.0.0:8080`) or to the host, as a rule. Boxes nest: a box can contain other boxes as well as processes, to any depth. It carries a base layer, stacked delta layers, an owner (`PID`), a permission mask (`RO`, `WO`, `XO`), a default action, resource rules, and ACLs. |
| **Process** | A sealed target workload running inside a box (tracked by host PID and internal slot index), capable of holding process-specific rule overrides. |
| **Rule** | A policy decision attached to a *set* of resources (a group: any mix of `syscall`, `instruction`, `mem`, `fd`, `file`, `net`, `env`, `proc`), all under one action: `ALLOW`, `DENY`, `HOOK`, or `EMULATE`, optionally combined with `LOG`. |
| **Event** | A nanosecond-timestamped telemetry record (`build`, `destroy`, `freeze`, `thaw`, `dump`, `configure`, `seal`, `read`, `write`, `execute`, or policy denial) streamed via the lock-free `mmap` ring. |

A box owns processes and nested boxes, boxes and processes own rules, delta layers shape the runtime environment, and events record every state transition in real time.

A box is a scope, not a job, so it has no "running" state of its own. It is **built** and **destroyed**; **freeze** holds every process inside so nothing the box owns is touched, and **thaw** resumes them; **dump** serializes the box, whole or in part, now or over a telemetry window. Rules are applied in place: add and delete mutate the live table directly, with no separate apply step. One `USHIELD_IOC_ACL` call writes every grant, whether it targets a box, a process, or the supervisor. Sealing takes a host process and its whole process graph into the box, so a workload cannot leave a descendant outside; that is powerful and sharp at once, because a child that suddenly finds a resource gone can break.

Rule resolution runs most-authoritative-first: **supervisor**, then **process**, then **box**, then the **supervisor baseline**. The supervisor can overwrite any process or box rule outright, and sets both the hard rules and the baseline, so it reaches the whole model from both ends. Treat the supervisor exactly as root: there is no difference between the two, and it is the single authority over the policy plane. That is a feature, not a hole. µShield is hardened by default and flexible by design, so it fits any setup, however strange, and how you wield the supervisor is on you, not on the module.

Access that no rule explicitly grants is denied, and the default denial kills the offending process rather than only failing the call. That matches bare hardware: touch memory that is not mapped, the CPU faults, and the process dies. The reaction is policy and can be switched to a failing call, a `HOOK`, or an `EMULATE`. By default it stays kill, settable globally by the supervisor, per box, or per process. A box is a mixed set of principals (processes, boxes, uids, gids, binary paths) that can span other boxes and the host, so one rule covers them all.

One weakness is worth stating plainly. Default-kill stops a single process from probing a denied resource and observing the result, because it dies before it can react. It does not make detection impossible in principle. Timing side-channels or a parent watching a forked child get killed instead of receiving an errno can still leak hints around termination. Because no state is carried between runs, turning those hints into a reliable signal is hard, though not impossible. Even default-kill is a policy choice rather than a hard constraint, since µShield is flexible enough to let you override that behavior globally, narrow it to specific boxes, or tune it down to individual processes.

The other side of that ledger favors the host. There is no hypervisor, so on bare metal the cpuid hypervisor bit stays clear, rdtsc is the metal's, and sidt/sgdt/sldt point at the real kernel; every VM-detection heuristic that assumes a vmexit has nothing to observe. Container probes (`/proc/self/cgroup`, `/.dockerenv`, `hostname`, `uname`, mounts) read the environment rather than the kernel, so a `CLONE` or `HOST` base makes them report the host, and the gate can `EMULATE` any file or syscall a probe touches. The one residual is the gate giving itself away. A mediated syscall pays a trap, so a process can try to measure syscall latency and infer that it is intercepted. That is a property of any in-line mediation, not of a hypervisor or a container, and it shrinks as the mediated set shrinks and as `ALLOW`/`DENY` decisions stay in Ring 0. Know the boundary before you rely on it.

---

## Runtime Capabilities & Ring-3 Primitives

Everything µShield exposes to userspace operates **live at runtime**. From standard Ring 3 C code, any supervisor or self-containing application can import `include/ushield_uapi.h` and combine the following primitives dynamically:

### 1. Live Syscall & Resource Hooking (`hook` and `emulate`)

When binary containment is not enough, µShield lets you reach directly into a running target from Ring 3 in plain C:

- **`hook(resource, handler)` (Read / Observe):** Non-destructive runtime observation. When the target invokes a hooked syscall or touches a monitored resource, Ring 0 briefly suspends the thread, packs its exact CPU registers (`rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9`) and instruction pointer (`RIP`) into a `ushield_hook_ctx` frame, and invokes your Ring 3 C callback. Once your handler inspects or logs the call, the host kernel executes the original operation untouched.
- **`emulate(resource, handler)` (Write / Synthesize):** Complete kernel-call replacement and fault injection. Ring 0 traps the call, delivers `ushield_hook_ctx` to your Ring 3 C handler, and skips the host kernel entirely. Your handler can inspect or rewrite arguments, fabricate synthetic return values, populate userspace buffers with virtualized data, or inject custom `errno` failures before Ring 0 resumes the target thread.

```c
emulate(SYS_openat, my_open);   /* synthesize filesystem responses live in C */
hook(SYS_connect, log_conn);    /* observe outbound sockets without blocking  */
```

Because hooks and emulators are registered per resource via `ioctl`, the cost is paid strictly on the exact call you choose to intercept. Unhooked paths continue running at native speed.

### 2. Hot-Patchable Policy Matrix & Live Resource Wiring

Every resource class (`USHIELD_RES_SYSCALL`, `USHIELD_RES_FD`, `USHIELD_RES_FILE`, `USHIELD_RES_NET`, `USHIELD_RES_ENV`, `USHIELD_RES_PROC`, `USHIELD_RES_MGMT`) is governed by an orthogonal action tuple (`ALLOW`, `DENY`, `HOOK`, `EMULATE`) bitwise-OR'd with `LOG`.

- **Zero-downtime rule updates:** Add, overwrite, or delete rules on an active box or running process at any moment. You can start a binary under permissive `ALLOW | LOG` rules, observe its behavior, and flip a specific syscall or file path to `DENY` or `EMULATE` mid-execution.
- **Custom fault responses:** Configure `DENY` rules with an explicit `override_errno` (such as `-EPERM`, `-EACCES`, or `-ENOENT`) to test error-handling paths cleanly without terminating the target.
- **Surgical cross-boundary sharing:** Push delta layers or resource rules at runtime to expose a single host file or UNIX socket into a box, or export a socket/service out of a sealed box to the host without opening broader namespaces.

### 3. Atomic Execution Control & Ring-0 Introspection

Supervisors can inspect and control sealed workloads directly from Ring 3 without attaching `ptrace` (leaving `TracerPid` clean and avoiding ptrace-detection anti-debugging):

- **Atomic pause and resume:** Freeze any running target process mid-execution (`USHIELD_IOC_PAUSE_TARGET`) and resume it cleanly (`USHIELD_IOC_RESUME_TARGET`) while inspecting memory or hot-patching its rule matrix.
- **Live state export and dumping (`DUMP` / `READ`):** Inspect and extract virtual memory regions (VMAs), open file descriptors, and box state from Ring 0 while the target is paused or running.
  - **Pre-exec sealing & self-containment:** Register target binaries so child processes are sealed before their first userspace instruction executes, or call `USHIELD_IOC_SEAL` from inside an application (a self-seal) to drop into a box on the fly.

### 4. Zero-Copy Nanosecond Telemetry (`mmap` Ring Buffer)

Every logged syscall, rule hit, policy denial, and box lifecycle transition is written into a lock-free shared-memory ring buffer mapped directly into userspace (`mmap` on `/dev/ushield`). Consumers read `ushield_event` entries directly from memory with nanosecond timestamps and zero syscall overhead per event.

### Why Live Runtime Control Is a Superpower

Traditional sandboxes and hypervisors bake configuration into static images or boot-time parameters: changing a policy or injecting a fault means rebuilding an image, reloading a kernel module, or restarting the workload from scratch. Because µShield mutates every box, delta layer, and rule table **live in Ring 0 without recompiles, reloads, or restarts**, the entire kernel policy plane becomes programmable at runtime:

- **Scriptable Automation & CI/CD (Upcoming Python SDK):** A thin Python library built directly on top of the `ushield` UAPI will expose box creation, live rule patching, fault injection, and telemetry streaming in a few lines of Python, making deterministic security testing, fuzzing harnesses, and automated sandbox pipelines effortless to wire into CI/CD.
- **Foundation for `uvm`, `udb`, and `ufuzz`:** Because µShield combines hardware MMU page-fault trapping, atomic pause/resume, VMA/FD dumping, and zero-`ptrace` Ring 0 introspection, it serves directly as the execution substrate for the upcoming µSystems suite:
  - **`uvm`:** A lightweight workstation and GUI layer built on top of µShield with pre-configured distro templates, visual resource wiring, and instant snapshots, giving you a QEMU/VMware-style workflow without booting a guest kernel.
  - **`udb`:** A next-generation debugger driven by hardware memory traps and live syscall synthesis instead of slow `ptrace` single-stepping.
  - **`ufuzz`:** A native-speed fuzzer that pairs MMU fault catching with deterministic `emulate()` fault injection across files, sockets, and syscalls.
---

## Using It

The userspace control plane communicates with `ushield.ko` through `ioctl` commands on `/dev/ushield` and a shared `mmap` telemetry ring. All structures and command macros are defined in `include/ushield_uapi.h`.

### 1. Claim Supervisor Control & Create a Box

A supervisor registers itself globally, defines a box with a base template and permission mask (`USHIELD_PERM_RO`, `USHIELD_PERM_WO`, `USHIELD_PERM_XO`), and pushes stackable delta layers for mounts or environment variables (unprivileged processes can run the exact same box workflow for their own scoped workloads without claiming supervisor):

```c
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <errno.h>
#include "ushield_uapi.h"

int fd = open("/dev/ushield", O_RDWR);

/* 1. Claim global supervisor status (single supervisor per host) */
ioctl(fd, USHIELD_IOC_REGISTER_SUPERVISOR);

/* 2. Create a box with a minimal base profile and read/exec permissions */
ushield_box_spec_t box = {
    .base_template = USHIELD_BASE_MINIMAL,
    .permissions   = USHIELD_PERM_RO | USHIELD_PERM_XO
};
ioctl(fd, USHIELD_IOC_BOX_BUILD, &box);   /* destroy / freeze / thaw / dump likewise */
```

### 2. Register and Seal a Target Process

Bind a binary to the policy engine so execution starts inside the sealed environment:

```c
ushield_target_config_t cfg = {
    .binary_path       = "/bin/app",
    .base_template     = USHIELD_BASE_MINIMAL,
    .default_perm_mask = USHIELD_PERM_READ | USHIELD_PERM_EXEC
};
ioctl(fd, USHIELD_IOC_REGISTER_TARGET, &cfg);
```

### 3. Hot-Patch Rules, Wire Resources & Inspect Live State

While the box and target process are actively running, you can modify resource permissions, inject rules, expose or mask paths, pause execution, or export state snapshots without restarting anything:

```c
/* Block and log openat (syscall 257) live with -EPERM */
ushield_resource_patch_t deny_open = {
    .binary_path    = "/bin/app",
    .resource_type  = USHIELD_RES_SYSCALL,
    .resource_id    = 257,
    .action         = USHIELD_ACTION_DENY | USHIELD_ACTION_LOG,
    .override_errno = -EPERM
};
ioctl(fd, USHIELD_IOC_PATCH_RESOURCE, &deny_open);

/* Freeze the target atomically, dump/inspect state, and resume */
ioctl(fd, USHIELD_IOC_PAUSE_TARGET, &target_pid);
/* ... inspect VMAs / FDs or push updated rules / export artifacts ... */
ioctl(fd, USHIELD_IOC_RESUME_TARGET, &target_pid);
```

### 4. Stream Live Telemetry

Map the kernel ring buffer once and consume nanosecond events directly from shared memory:

```c
struct ushield_ring_buffer *ring =
    mmap(NULL, sizeof(*ring), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);

/* Consume ring->events[tail..head] in zero-copy shared memory */
```

### 5. Share Access with an ACL, and Set the Creation Policy

An owner (or the supervisor) hands out access at the bit level; the supervisor
decides what non-supervisors may create:

```c
/* Grant uid 1001 VIEW, READ and DUMP on box 0, nothing more. */
ushield_acl_request_t grant = {
    .target = USHIELD_ACL_TARGET_BOX,
    .op     = USHIELD_ACL_OP_SET,
    .box    = 0,
    .entry  = { .principal = { .kind = USHIELD_PRINCIPAL_UID, .id = 1001 },
                .perms     = USHIELD_PERM_OBSERVER }
};
ioctl(fd, USHIELD_IOC_ACL, &grant);
grant.op = USHIELD_ACL_OP_DEL;            /* revoke: same principal */
ioctl(fd, USHIELD_IOC_ACL, &grant);

/* Supervisor only: allow everyone to create boxes, deny uid 1001 the rest. */
ushield_policy_t policy = { .default_allow = USHIELD_CREATE_BOX,
                            .rule_count = 1,
                            .rules[0] = { .principal = { .kind = USHIELD_PRINCIPAL_UID,
                                                         .id = 1001 },
                                          .deny = USHIELD_CREATE_TARGET } };
ioctl(fd, USHIELD_IOC_POLICY_SET, &policy);
```

### 6. Run a Program in a Box (`ushield-run`)

`ushield-run` builds a real box out of Linux namespaces and runs a program inside it:

```sh
# EMPTY base: nothing shared, the program sees only an empty root
ushield-run --base empty -- /bin/true

# MINIMAL base: read-only /usr /lib /lib64 /bin /sbin /etc, plus /dev and /proc
ushield-run --base minimal -- /bin/echo "hello from the box"

# CLONE base: a mediated 1:1 mirror of the host, read-only
ushield-run --base clone -- /bin/sh

# HOST base: a 1:1 mirror that may reach everything unless a rule prohibits it
ushield-run --base host -- /bin/sh

# share a host directory in read-write, set an env var, and mask /etc
ushield-run --base minimal -b /srv/data:/data:rw -e APP=prod -k /etc -- /opt/app

# isolate the network instead of sharing the host's
ushield-run --base minimal --net none -- /bin/ping -c1 127.0.0.1
```

It works unprivileged where user namespaces are enabled (it takes a user namespace and maps root inside), and as root it uses the host uid directly. When `ushield.ko` is loaded, the launcher seals the process into the box (`USHIELD_IOC_SEAL`), so it appears in the telemetry ring and can carry per-process rules.

Boxing is done with namespaces, not seccomp: sharing (a host path in, a box path out, or two boxes together) is a bind mount or a passed fd, which a syscall filter cannot express. Ring 0 enforcement (the memory firewall and the syscall gate) will later replace the userspace isolation for the security-critical part.

See `include/ushield_uapi.h` for the complete ABI, including `USHIELD_IOC_SEAL`, delta layer stacking, box lifecycle (`BUILD`, `DESTROY`, `FREEZE`, `THAW`, `DUMP`), the single `USHIELD_IOC_ACL`, and Ring-3 upcall hook registration.

---

## Development Log

### Current Stance

| Area | State |
| :--- | :--- |
| `ushield.ko` builds (`modpost` + BTF) and loads; `/dev/ushield` | ✅ working |
| Control `ioctl`s, target registry, delta layers, resource patches | ✅ working |
| Lock-free telemetry ring (`mmap`), decoded by the daemon/test | ✅ working |
| Box lifecycle (build/destroy/freeze/thaw/dump) + permission checks | ✅ working |
| Userspace box launcher (`ushield-run`): user/mount/pid/uts/ipc namespaces, base templates, delta mounts, exec | ✅ working |
| Kernel process sealing (`USHIELD_IOC_SEAL`) and per-process telemetry | ✅ working |
| Kernel-side box policy (base/deltas applied in Ring 0) and memory firewall | 🚧 skeleton |
| Network namespace isolation / sharing (netns + veth + port forward) | ⏳ planned |
| `ushieldd` priv-sep daemon, end-to-end smoke test | ✅ working |
| Privilege framework: one evaluator (`ushield_authorize` / `ushield_authorize_create`) | ✅ working |
| Stable identity (owner is a uid principal; PID principals pin `start_time`) | ✅ working |
| Granular per-principal ACLs (one `USHIELD_IOC_ACL` for box / process / supervisor; bit-level + presets) | ✅ working |
| Rule scopes + resolver (supervisor > process > box > supervisor baseline; `USHIELD_IOC_RULE` / `USHIELD_IOC_RESOLVE`) | ✅ working |
| Supervisor creation rules (`POLICY_SET` / `POLICY_GET`, per-principal overrides) | ✅ working |
| Box membership (`BOX_MEMBER_ADD` / `BOX_MEMBER_DEL`; uid/gid/pid/path/box/process members) | ✅ working |
| Supervisor password (optional non-root auth, PBKDF2-HMAC-SHA256 in a root-only file) | ✅ working |
| Supervisor binary pinning (fs-verity / IMA) | ⏳ planned (kernel/fs bound; kept out on purpose) |
| Policy/ACL persistence across unload/reboot | ⏳ planned (state is in-memory only; low priority) |
| `master` renamed to `supervisor` everywhere | ✅ working |
| Memory firewall | 🚧 in progress |
| Syscall gate (allow-by-default + hook set) | 🚧 in progress |
| `EMULATE` / `HOOK` upcall loop | 🚧 in progress |
| Introspection (VMA/FD dump, atomic pause/resume) | ⏳ planned |
| HTTP API / Web UI | ⏳ planned |

**What Ring 0 enforces today.** Every control `ioctl` funnels into one evaluator. `ushield_authorize(set, verb)` resolves the *calling* task (never a caller-supplied actor) and allows it if it is the supervisor, the object's owner, or holds the verb bit through the base mask or an ACL grant; otherwise it denies and the caller streams an `ATTENTION` event. `ushield_authorize_create(class)` gates creation through the supervisor policy, so a low-privileged principal may create a box, register a target or seal a process only if the supervisor allows that class. Ownership is a uid principal, and PID principals carry the process start time, so a recycled pid cannot inherit rights. The ACL mechanics are per-bit (`READ`/`WRITE`/`EXEC`/`FS`/`NET`/`ENV`/`PROC`/`MGMT` plus `VIEW`/`CONFIGURE`/`START`/`STOP`/`PAUSE`/`DUMP`/`DELETE`/`SHARE`) with `OBSERVER`/`OPERATOR`/`ADMIN` presets.

Until the firewall and gate land, µShield is not a security boundary, and no such claim is made.

### Roadmap

- [x] **Phase 0** - project layout, Makefiles, QEMU/KVM dev VM.
- [x] **Phase 1** - LKM skeleton, `/dev/ushield`, char device.
- [x] **Phase 2** - canonical UAPI, supervisor registration.
- [x] **Phase 3** - zero-copy telemetry ring (`mmap`).
- [x] **Phase 4** - priv-sep daemon, target registry, delta layers, resource patches.
- [x] **Box membership** - named mixed sets (uid/gid/pid/binary path/box/process) for sharing and policy.
- [ ] **Sharing (`USHIELD_IOC_SHARE`) and cross-process sealing** - share a resource from one principal/box to a box, and seal processes you own or are privileged over.
- [x] **Box lifecycle** - build, destroy, freeze, thaw, dump (a box is a scope, not a job).
- [x] **Seal** - take a host process into a box; a self-seal is just `seal(me)`.
- [x] **Unified ACL** - one `USHIELD_IOC_ACL` writes every grant (box, process, supervisor).
- [x] **Rule resolution** - supervisor > process > box > supervisor baseline, written by one `USHIELD_IOC_RULE` and queried with `USHIELD_IOC_RESOLVE`.
- [x] **Resource groups** - one rule carries a mixed set of targets (say two syscalls, three instructions and a memory range) under a single action.
- [x] **Seal the graph** - sealing a process takes its entire process graph, not just the one pid.
- [ ] **REAL EMULATION mode** - a box, or a single process, can run fully emulated on wish: a small user-space CPU plus emulated syscalls, so the host sees only the runtime and the workload is a fully synthetic process.
- [x] **Box runtime (userspace)** - real user/mount/pid/uts/ipc namespaces, base templates, delta mounts, exec, and kernel process sealing (`ushield-run`).
- [ ] **Kernel box policy** - apply the base and delta layers, and run the memory firewall, in Ring 0. Today the kernel stores them and the launcher applies them in userspace.
- [ ] **Network isolation and sharing** - netns + veth + port forwarding, or share the host netns, as a per-box choice.
- [x] **Privilege framework** - one evaluator, stable identities, owners, granular ACLs, supervisor creation rules.
- [x] **Supervisor password** - optional non-root auth via a salted PBKDF2-HMAC-SHA256 in a root-only file.
- [ ] **Supervisor binary pinning** - fs-verity or IMA, so a pinned non-root binary needs no password.
- [ ] **Persistence** - save and restore boxes, targets, ACLs, deltas and patches. Today everything lives in kernel memory and is lost on unload or reboot; low priority.
- [ ] **Root supervisor takeover** - root should be able to force-takeover the role even while a non-root supervisor is alive (today root is stopped by the same `EBUSY`). Either evict the current supervisor, or take it over temporarily and hand it back. Not decided yet.
- [ ] **Phase 5** - syscall gate: mediate the firewall-moving set (seccomp + eBPF LSM).
- [ ] **Phase 6** - memory firewall: sealed targets + page-permission enforcement.
- [ ] **Phase 7** - `EMULATE` / `HOOK`: synthetic replies + Ring 3 upcall loop.
- [ ] **Instruction tracing (opt-in)** - `USHIELD_RES_INSTRUCTION`: single-step a box or a process and answer from the gate, off by default; the fast path is untouched.
- [ ] **The execution gate** - a per-process choice of native CPU or `EMULATE`/`HOOK` per instruction or syscall, so the slow path can be traced end to end.
- [ ] **Phase 8** - introspection: VMA/FD dump, atomic pause/resume.
- [ ] **Phase 9** - HTTP API / Web UI; swap the HTTP layer for `uhttp`.

### Build & Run

Needs a C11 toolchain and the matching kernel headers (plus `dwarves`/`pahole`):

```bash
sudo apt-get install -y build-essential dwarves "linux-headers-$(uname -r)"

make all                 # ushieldd + ushield.ko + tests
sudo tests/run_smoke.sh  # build, load, end-to-end smoke test, unload

# Optional: set the supervisor password (stored as a salted hash, mode 0600)
sudo daemon/ushieldd --set-password
```

Or manually:

```bash
make daemon
make kernel
sudo insmod kernel/ushield.ko
./dist/ushield_smoke
sudo rmmod ushield
```

### Layout

```text
include/ushield_uapi.h   the shared ABI (self-contained, boundary-safe)
kernel/                  ushield.ko  (main, box, process, event)
daemon/                  ushieldd     (priv-sep control plane)
tests/ushield_smoke.c    end-to-end UAPI test
configs/ushield.conf     runtime config (placeholder)
examples/terminal.svg    terminal preview
```

### License & Authorship

Built by **[tralsesec](https://github.com/tralsesec)** under **[µSystems](https://github.com/u-systems)**. Kernel module: **GPL-2.0** · Daemon: **MIT**.
