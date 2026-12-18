import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from .policy import Invalid, prepare


def publish(path, document):
    # A hard link creates the destination atomically and fails if it exists.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        staging = Path(temp.name)
        try:
            temp.write(document)
            temp.flush()
            os.fsync(temp.fileno())
            temp.close()
            os.link(staging, path)
        finally:
            staging.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(prog="harshave", allow_abbrev=False)
    commands = parser.add_subparsers(required=True, dest="command")
    for name, help_text in [
        ("check", "preview removals without writing"),
        ("scrub", "create a redacted HAR"),
    ]:
        command = commands.add_parser(name, help=help_text)
        command.add_argument("input", type=Path)
        if name == "scrub":
            command.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        document, summary = prepare(args.input)
        if args.command == "scrub":
            publish(args.output, (json.dumps(document, indent=2, allow_nan=False) + "\n").encode())
        print(summary)
        return 0
    except Invalid as error:
        message = str(error)
    except FileExistsError:
        message = "output already exists"
    except OSError:
        message = "could not read input or publish output"
    except (ValueError, OverflowError, RecursionError):
        message = "invalid JSON or HAR data"
    print(f"harshave: {message}", file=sys.stderr)
    return 1
