"""Run the shipped read templates against a disposable, offline, locally cached Linux image.

Use python -m tests.verify_inspection_linux [--image python:3.11-slim].
A minimal image lacks some system tools. Their absence must be explicit, never a green result.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess

from center.backend.app.inspection import engine


def exercise(image="python:3.11-slim"):
    if not re.fullmatch(r"[a-z0-9][a-zA-Z0-9./:@_-]{0,200}", image):
        raise ValueError("invalid image")
    checks = {item["id"]: item["command"] for spec in engine.templates() for item in spec["commands"]}
    script = []
    for key, command in checks.items():
        script.append(f"printf '\\nWF_SECTION {key}\\n'\n(\n{command.replace('WF_SINCE','')}\n)\n"
                      "printf '\\nWF_EXIT %d\\n' \"$?\"")
    result = subprocess.run(
        ["docker", "run", "--pull=never", "-i", "--rm", "--network=none", "--read-only",
         "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=256m",
         "--entrypoint=/bin/sh", image, "-s"],
        input="\n".join(script), text=True, capture_output=True, timeout=90, check=True,
    )
    output = {}
    for block in result.stdout.split("\nWF_SECTION ")[1:]:
        key, _, block = block.partition("\n")
        raw, _, code = block.rpartition("\nWF_EXIT ")
        if key not in checks or key in output:
            raise RuntimeError("invalid task receipt")
        if int(code) != 0:
            output[key] = {43: "denied", 44: "unsupported", 127: "unsupported"}.get(int(code), "failed")
        else:
            try:
                data = engine.CHECKS[key][1](raw)
            except (ValueError, TypeError, IndexError, KeyError, OSError, OverflowError):
                output[key] = "invalid"
            else:
                output[key] = "incomplete" if data.get("gaps") else "ok"
    print(json.dumps(output, sort_keys=True))
    if not (output.keys() == checks.keys() and all(output[k] == "ok" for k in (
            "resources", "accounts", "platform", "packages")) and not {"failed", "invalid"} & set(output.values())):
        raise RuntimeError("invalid Linux inspection output")
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="python:3.11-slim")
    exercise(parser.parse_args().image)
