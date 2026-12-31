# Box bundles and state

A `.box` is the self-contained on-disk form of one box. It is directory-first:
the runtime uses the tree directly, and a packed archive is the same tree in one
file. The packed form is not transport-only; it still contains the full box and
its state.

```text
name.box/
  box/          guest-visible root filesystem and files
  internal/     hidden metadata, compatibility sidecars and policy layers
  state/        optional snapshot of runtime state
```

`box/` is what the guest can see. `internal/` is never mounted into the guest
view. It holds the data that describes the box but is not part of the guest's
world: compatibility sidecars, policy layers, small metadata files and any
hidden rootfs a translator needs for file-shaped sidecars. `state/` is optional
and holds a snapshot: task contexts, memory pages, handle tables and device
state.

There is no mandatory opaque manifest. Conventional paths and small metadata
files are the manifest. A separate manifest file is allowed when it makes a
tool simpler, but the tree itself remains authoritative.

A base `.box` can run read-only with a delta kept in RAM. The delta is not
written back automatically. An explicit dump writes it into `state/` or into a
new `.box`. A snapshot can capture only the environment or the full live
memory of the box.

A memory snapshot records the pages that are actually live, not a fixed raw RAM
reservation. That usually makes it much smaller than a VM RAM dump. It is not a
guarantee: a process that has touched 16 GB can still produce a large snapshot.
Sparse storage, compression and deduplication help, but they do not change what
was live.

The open layout question is whether the hidden data should be a separate
`internal/` tree, as above, or a single rootfs with a secure hidden marking.
A single rootfs must prove that the guest cannot discover the hidden data and
cannot infer it through timing or side channels. Until that is proven, the
separate tree is the safer default.

Compatibility sidecars are the extra information that one OS has and another
does not. They are hidden from the guest and parsed by the translator only when
the affected resource is used. They are data, not a second kernel.

## Metadata and sidecars

The bundle does not require an opaque manifest. It may contain a small
key=value file at `internal/box.meta`:

```text
ushield-box-format=1
name=example
created_ns=0
guest_os=linux
host_os=linux
rootfs=box
internal=internal
state=state
```

Unknown keys are ignored and preserved by tools. A file with an unsupported
format number is rejected. If `internal/box.meta` is absent, the standard
directory names and format 1 are assumed.

Translator-owned sidecar data lives under `internal/sidecars/<unit>/`, for
example `internal/sidecars/windows-linux/`. The filename and payload are owned
by that translation unit and are opaque to the guest. A translator reads a
sidecar only when the affected resource is used.

## Building a box

A build starts from an empty base and applies the box's layers:

1. Validate the target directory and the source rootfs.
2. Create `box/`, `internal/` and `state/`.
3. Copy or fold the rootfs into `box/`.
4. Write `internal/box.meta` if the caller supplied values beyond the defaults.
5. Copy policy and sidecar data into `internal/`.
6. Reject symlinks in the guest tree that are absolute or escape the rootfs
   through `..`.
7. Never place hidden metadata in `box/`; the guest rootfs is exactly `box/`.

A snapshot or delta is written atomically through a temporary sibling
directory followed by rename, so a failed dump cannot leave a half-written
bundle.

## Parsing a box

Parsing does not execute anything from the bundle:

1. Open the bundle directory and require `box/`, `internal/` and `state/` to be
   directories.
2. Read `internal/box.meta` if present; apply defaults for missing keys and
   reject unknown format versions.
3. Validate the guest tree for escaping symlinks.
4. Enumerate `state/` snapshots and `internal/sidecars/` separately from the
   guest view.
5. Hand policy metadata, sidecar metadata and state metadata to the policy
   engine and translator; the guest never receives `internal/` or `state/`.

The parser reports the bundle path, format, guest/host OS labels, rootfs path
and state entries. It never follows a symlink out of `box/`.

## Snapshots and deltas

`state/` stores optional snapshots. The base snapshot format is:

```text
state/
  <snapshot-name>/
    snapshot.meta
```

`snapshot.meta` is key=value:

```text
ushield-snapshot-format=1
kind=environment
created_ns=0
tasks=0
pages=0
```

`kind` is `environment` when only the box view and metadata are captured, or
`memory` when task contexts, live memory pages and handle tables are included.
A memory snapshot records only live pages, not a fixed raw RAM reservation.
A base `.box` can run read-only with a RAM delta; only an explicit dump writes
that delta into `state/` or a new `.box`.

## Packed form

A packed `.box` is the same tree in one archive. It is not a transport-only
container: it contains the rootfs, hidden metadata, sidecars and state. The
archive is expanded to a directory before execution. The directory form is the
authoritative runtime representation.
