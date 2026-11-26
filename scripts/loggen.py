"""Ambient demo log generator.

Writes realistic-but-benign Linux auth/syslog and Windows JSON events to the
shared sim-logs volume; Vector tails them. No attack traffic here - use
`make simulate` for that. Runs forever at LOGGEN_INTERVAL_SECONDS cadence.
"""

from __future__ import annotations

import json
import os
import random
import socket
import time
from datetime import UTC, datetime
from pathlib import Path

SIM_DIR = Path(os.environ.get("SIM_DIR", "/var/log/sim"))
INTERVAL = float(os.environ.get("LOGGEN_INTERVAL_SECONDS", "2"))
HOSTNAME = socket.gethostname()

USERS = ["dev01", "dev02", "ops01", "admin", "jenkins"]
SHELL_CMDS = ["systemctl status nginx", "df -h", "docker ps", "git pull", "tail -n 20 app.log"]
PS_CMDS = ["Get-Process", "Get-Service wuauserv", "Get-EventLog -LogName System -Newest 5"]
IPS = ["192.168.1.20", "192.168.1.31", "192.168.1.44", "10.0.0.15"]


def now() -> datetime:
    return datetime.now(UTC)


def syslog_ts(dt: datetime) -> str:
    return dt.strftime("%b %d %H:%M:%S")


class Writer:
    def __init__(self) -> None:
        SIM_DIR.mkdir(parents=True, exist_ok=True)
        self.auth = SIM_DIR / "linux-auth.log"
        self.syslog = SIM_DIR / "syslog.log"
        self.windows = SIM_DIR / "windows.json"
        for f in (self.auth, self.syslog, self.windows):
            f.touch(exist_ok=True)

    def auth_line(self, line: str) -> None:
        with self.auth.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def syslog_line(self, line: str) -> None:
        with self.syslog.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def windows_event(self, event: dict) -> None:
        with self.windows.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")


def login_line(dt: datetime, user: str, ip: str) -> str:
    pid = random.randint(1000, 9999)
    sport = random.randint(40000, 60000)
    return (
        f"{syslog_ts(dt)} labhost sshd[1{pid}]:"
        f" Accepted password for {user} from {ip} port {sport} ssh2"
    )


def sudo_line(dt: datetime, user: str) -> str:
    cmd = random.choice(SHELL_CMDS)
    return (
        f"{syslog_ts(dt)} labhost sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ;"
        f" USER=root ; COMMAND=/usr/bin/{cmd}"
    )


def windows_logon(dt: datetime, user: str) -> dict:
    return {
        "@timestamp": dt.isoformat(),
        "event": {"code": "4624", "provider": "Microsoft-Windows-Security-Auditing"},
        "user": {"name": user, "domain": "LAB"},
        "host": {"name": "WIN-LAB01"},
        "winlog": {"channel": "Security", "event_id": 4624},
        "message": f"An account was successfully logged on. SubjectUserName: {user}",
    }


def main() -> None:
    writer = Writer()
    counter = 0
    while True:
        counter += 1
        dt = now()
        try:
            # normal-looking traffic
            writer.auth_line(login_line(dt, random.choice(USERS), random.choice(IPS)))
            if counter % 3 == 0:
                writer.auth_line(sudo_line(dt, random.choice(USERS)))
            if counter % 5 == 0:
                writer.syslog_line(
                    f"{syslog_ts(dt)} labhost systemd[1]: Finished Daily apt download activities."
                )
            if counter % 4 == 0:
                writer.windows_event(windows_logon(dt, random.choice(USERS)))
            if counter % 7 == 0:
                # benign router syslog
                src = random.randint(2, 50)
                writer.syslog_line(
                    f"{syslog_ts(dt)} router kernel: ACCEPT IN=eth0 SRC=192.168.1.{src}"
                    " DST=192.168.1.1 DPT=443 PROTO=TCP"
                )
        except OSError as exc:
            print(f"write failed: {exc}", flush=True)
        time.sleep(INTERVAL + random.uniform(0, INTERVAL / 2))


if __name__ == "__main__":
    main()
