"""Use the real admission consumer with the private rehearsal's protected inputs."""

from contextlib import ExitStack
import io
import os
import socket
import subprocess
import time
from unittest.mock import patch

from oc_openai import session_admission
from oc_openai.cli import StreamTerminal
from oc_openai.ordinary_foreground_owner import HeldOrdinaryReservation, ReservationOrdinaryAdmissionOwner
from oc_openai.session_admission import ADMISSION_SECONDS, AdmissionChannel
from oc_providers.ordinary_discovery_config import StockDiscoveryConfig

from fixture_case import FixtureRefused


def collect_discovery(binding, channel: AdmissionChannel, *, controller_pid: int) -> StockDiscoveryConfig:
    if type(controller_pid) is not int or controller_pid <= 0 or controller_pid != os.getppid():
        raise FixtureRefused()
    if type(channel) is not AdmissionChannel or channel.parent != controller_pid:
        raise FixtureRefused()

    terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())
    reservation = HeldOrdinaryReservation(binding, expires_at=time.monotonic() + ADMISSION_SECONDS + 5)
    try:
        owner = ReservationOrdinaryAdmissionOwner(reservation)
        with ExitStack() as scope:
            scope.enter_context(patch.object(terminal, "attended", return_value=True))
            sentinels = [scope.enter_context(patch.object(module, name, side_effect=FixtureRefused))
                         for module, name in (
                (channel, "acknowledge"),
                (session_admission, "_plan_admitted_launch"),
                (socket, "socket"),
                (subprocess, "Popen"),
            )]
            status, result = owner.run(channel, terminal)
            if any(sentinel.called for sentinel in sentinels):
                raise FixtureRefused()
    finally:
        reservation.revoke()

    if status != 0 or type(result) is not StockDiscoveryConfig:
        raise FixtureRefused()
    if terminal.writer.getvalue() or terminal.errors.getvalue():
        raise FixtureRefused()
    return result
