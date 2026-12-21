"""Argument list for the rootless detonation container. Only builds and checks a list; nothing is started here.

The caller runs the list without a shell (``docker run ...``). Host values (target, output folder, image, runtime) are
validated before they are placed into a ``--mount`` value, so a comma, quote or leading dash cannot add options.
"""

from __future__ import annotations

import re
from pathlib import Path

from . import _consts

RUNTIMES = _consts.RUNTIMES
DEFAULT_IMAGE = _consts.DEFAULT_IMAGE
UID_GID = "65532:65532"
IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9._/-]{0,100}(?::[A-Za-z0-9][A-Za-z0-9._-]{0,63})?")
REQUIRED_FLAGS = (
    "--network=none",
    "--cap-drop=ALL",
    "--read-only",
    "--pids-limit=64",
    "--memory=128m",
    "--security-opt=no-new-privileges:true",
    f"--user={UID_GID}",
)
FORBIDDEN = ("--privileged", "--network=host", "--net=host", "--pid=host", "--cap-add", "--device", "--userns=host",
             "--security-opt=seccomp=unconfined", "--security-opt=apparmor=unconfined")
_BAD_PATH_CHARS = re.compile(r"[,\"'\x00-\x1f]")


class SpecError(ValueError):
    """Unsafe or unusable detonation request."""


def _host_dir(value: str | Path, what: str, *, must_exist: bool) -> str:
    text = str(value)
    if not text or text.startswith("-") or _BAD_PATH_CHARS.search(text):
        raise SpecError(f"{what}: unsafe characters in path")
    path = Path(text).resolve()
    resolved = str(path)
    if _BAD_PATH_CHARS.search(resolved) or (must_exist and not path.is_dir()):
        raise SpecError(f"{what}: not an existing directory" if must_exist else f"{what}: unsafe path")
    return resolved


def build_run_args(target: str | Path, out_dir: str | Path, command: list[str], *, runtime: str = "docker",
                   image: str = DEFAULT_IMAGE) -> list[str]:
    """``docker|podman run`` argument vector: no network, no capabilities, read-only root, limited, rootless."""
    if runtime not in RUNTIMES:
        raise SpecError(f"runtime must be one of {', '.join(RUNTIMES)}")
    if not IMAGE_RE.fullmatch(image):
        raise SpecError("image name is not allowed")
    if not command or any(("\x00" in part or "\n" in part or "\r" in part) for part in command):
        raise SpecError("a detonation command without NUL or newline characters is required")
    src = _host_dir(target, "target", must_exist=True)
    out = _host_dir(out_dir, "out-dir", must_exist=False)
    args = [runtime, "run", "--rm", *REQUIRED_FLAGS, "--memory-swap=128m", "--tmpfs=/tmp:rw,noexec,nosuid,size=16m",
            "--mount", f"type=bind,src={src},dst=/work,readonly",
            "--mount", f"type=bind,src={out},dst=/out",
            image, *command]
    problems = validate_args(args)
    if problems:
        raise SpecError("; ".join(problems))
    return args


def validate_args(args: list[str]) -> list[str]:
    """Problems found in a ``run`` vector (empty list means every mandatory isolation flag is present)."""
    problems: list[str] = []
    if len(args) < 3 or args[0] not in RUNTIMES or args[1] != "run":
        return ["not a docker/podman run vector"]
    options = args[: _image_index(args)]
    for flag in REQUIRED_FLAGS:
        if flag not in options:
            problems.append(f"missing {flag}")
    for bad in FORBIDDEN:
        if any(o == bad or o.startswith(bad + "=") for o in options):
            problems.append(f"forbidden {bad}")
    mounts = [options[i + 1] for i, o in enumerate(options[:-1]) if o == "--mount"]
    if not any(m.endswith("dst=/work,readonly") for m in mounts):
        problems.append("target must be mounted read-only at /work")
    return problems


def _image_index(args: list[str]) -> int:
    skip = {"--mount"}
    i = 2
    while i < len(args):
        if args[i] in skip:
            i += 2
        elif args[i].startswith("-"):
            i += 1
        else:
            return i
    return len(args)
