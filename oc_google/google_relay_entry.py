"""Inert container entrypoint for the unqualified Google text relay."""

import re
import sys


INERT_REFUSAL = "google_relay_inert_refusal\n"
_INCARNATION = re.compile(r"inc_[0-9a-f]{32}\Z", re.ASCII)
_DECIMAL = re.compile(r"[1-9][0-9]{0,18}\Z", re.ASCII)
_MAX_INTEGER = 2**63 - 1


class _UsageError(ValueError):
    pass


def parse_args(argv):
    if type(argv) not in (list, tuple) or len(argv) != 5 or not all(type(value) is str for value in argv):
        raise _UsageError("invalid arguments")
    incarnation, generation_text, deadline_text, port_text = argv[1:]
    if not _INCARNATION.fullmatch(incarnation):
        raise _UsageError("invalid incarnation")
    if not _DECIMAL.fullmatch(generation_text) or not _DECIMAL.fullmatch(deadline_text):
        raise _UsageError("invalid generation")
    generation, deadline = int(generation_text), int(deadline_text)
    if generation > _MAX_INTEGER or deadline > _MAX_INTEGER:
        raise _UsageError("integer overflow")
    if not re.fullmatch(r"84(?:0[1-9]|1[0-6])", port_text, re.ASCII):
        raise _UsageError("invalid port")
    return incarnation, generation, deadline, int(port_text)


def refuse(argv, stdout, stderr):
    try:
        parse_args(argv)
    except _UsageError:
        pass
    stderr.write(INERT_REFUSAL)
    return 64


def main(argv=None, stdout=None, stderr=None):
    return refuse(
        sys.argv if argv is None else argv,
        sys.stdout if stdout is None else stdout,
        sys.stderr if stderr is None else stderr,
    )


if __name__ == "__main__":
    raise SystemExit(main())
