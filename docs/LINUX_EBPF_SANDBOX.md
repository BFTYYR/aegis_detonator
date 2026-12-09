# Linux rootless detonation and trace replay

Aegis never runs a sample on the development host. Dynamic evidence comes from a disposable Linux
sandbox (a CI runner or a throw-away VM). The host only parses the resulting text log.

## Flow

1. `python -m aegis_detonator gen-runner --out detonate.sh -- <install command>` writes a POSIX
   `sh` script. Every argument is quoted with `shlex.quote`; the generator never invokes a shell.
2. On the Linux runner, `sh detonate.sh`:
   * creates a temp "canary home" containing fake `~/.ssh/id_rsa`, `~/.aws/credentials` and `.env`;
   * runs the command under `env -i`, `timeout --foreground 60`, and
     `unshare --user --map-root-user --net --pid --fork --mount-proc`, which needs no root and gives
     the process an empty network namespace;
   * traces `execve`, `openat`, `connect`, `sendto` with `strace -f -qq -ttt`;
   * calls `replay-trace` on the log and writes `aegis-trace.sarif` and `aegis-trace.html`.
3. `replay-trace` converts the log into the same Capability Graph used by static scans, so
   `--baseline capabilities.json` produces a real capability diff of observed behaviour.

## What the replay recognises

| Syscall | Meaning |
| --- | --- |
| `execve` | `process_exec`; network tools are medium, binaries from `/tmp`, `/var/tmp`, `/dev/shm` are high. Failed `execve` (PATH probing) is ignored |
| `openat` / `open` | credential files (`.ssh`, `.aws`, `.env`, `.npmrc`, ...) are `fs_read_sensitive`; `/proc/*/environ` is `env_secret_access`; writes to shell profiles, cron or `authorized_keys` are high `fs_write` |
| `connect` / `sendto` with an address | `network_egress`; loopback ignored, RFC 1918 and ULA medium, everything else high. IPv4 and IPv6 are parsed. `sendto` without an address is ignored |

Because the sandbox has no network, `connect` fails with `ENETUNREACH`, but the attempt is logged
and is what the replay reports. Unfinished (`<unfinished ...>`) calls and `[pid N]` prefixes are
handled. A sensitive read plus an egress attempt in one trace is a critical `AEGIS-EXFIL-CHAIN`.

## eBPF

Any tracer that emits strace-compatible lines for the same four syscalls (for example `bpftrace`
or `tracee` output rendered to that format) can be replayed. Use `strace` for the default runner;
it needs no kernel privileges beyond `ptrace` of your own child process.

## Host requirements

* Linux with unprivileged user namespaces. On Ubuntu 24.04 runners set
  `kernel.apparmor_restrict_unprivileged_userns=0` (the workflow template does this).
* `strace`, `util-linux` (`unshare`), `coreutils` (`timeout`), `python3`.

## Safety notes

* The runner script is the only place where a sample executes, and only inside the namespace.
* Review the generated script before first use; it is plain text by design.
* Kernel-level escapes from user namespaces are outside this tool's threat model. Use a throw-away
  VM for samples you consider actively hostile.
