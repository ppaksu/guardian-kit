#!/usr/bin/env python3
"""Keep the receiver and worker attached to a stable, private FIFO.

The worker cannot reopen a closed stdin. Holding both FIFO ends open lets a
restarted receiver resume the same worker, while a restarted worker performs
its normal startup RPC reconciliation before consuming buffered input.
"""

import argparse
import fcntl
import json
import os
from pathlib import Path
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RECEIVER = ROOT / "target/release/guardian-feed-receiver"
DEFAULT_WORKER = ROOT / "worker/target/debug/guardian-feed-worker"
WS_RECEIVER = ROOT / "scripts/solana-ws-feed.py"
CASE_STORE = ROOT / "scripts/guardian-cases.py"
LLM_DISPATCH = ROOT / "scripts/guardian-llm-dispatch.py"
POLL_SECONDS = 0.1


def arguments():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--socket", type=Path,
                        help="the socket_path in the Geyser plugin configuration")
    parser.add_argument("--ws-url",
                        help="Solana WebSocket endpoint; selects the confirmed account feed instead of Geyser")
    parser.add_argument("--worker-policy", required=True, type=Path)
    parser.add_argument("--receiver-policy", type=Path)
    parser.add_argument("--stream", action="store_true",
                        help="use the stream receiver required by plugin43")
    parser.add_argument("--receiver", type=Path, default=DEFAULT_RECEIVER)
    parser.add_argument("--worker", type=Path, default=DEFAULT_WORKER)
    parser.add_argument("--state-root", type=Path,
                        help="parent directory for a private run directory and logs")
    parser.add_argument("--run-dir", type=Path,
                        help="reuse this private guardian-pipeline-* directory across external restarts")
    parser.add_argument("--case-db", type=Path,
                        help="enable an independent case-store process using this SQLite file")
    parser.add_argument("--llm-discord", action="store_true",
                        help="send optional read-only LLM follow-ups after Discord case alerts")
    parser.add_argument("--case-genesis-hash",
                        help="known network genesis hash for an offline case-store test")
    parser.add_argument("--heartbeat-timeout-secs", type=float, default=30,
                        help="restart a worker or receiver whose main path stops progressing")
    return parser.parse_args()


def check_inputs(args):
    if args.llm_discord and args.case_db is None:
        raise ValueError("--llm-discord requires --case-db")
    if not 1 <= args.heartbeat_timeout_secs <= 300:
        raise ValueError("heartbeat timeout must be between 1 and 300 seconds")
    if (args.socket is None) == (args.ws_url is None):
        raise ValueError("choose exactly one of --socket and --ws-url")
    if args.ws_url is not None and (args.stream or args.receiver_policy is not None):
        raise ValueError("--stream and --receiver-policy require --socket")
    for name in ("worker_policy", "receiver_policy"):
        value = getattr(args, name)
        if value is not None and not value.is_file():
            raise ValueError(f"{name.replace('_', '-')} does not exist: {value}")
    for name in (("worker",) if args.ws_url is not None else ("receiver", "worker")):
        value = getattr(args, name)
        if not value.is_file() or not os.access(value, os.X_OK):
            raise ValueError(f"{name} is not executable: {value}")
    if args.socket is not None and not args.socket.parent.is_dir():
        raise ValueError(f"socket parent does not exist: {args.socket.parent}")
    if args.ws_url is not None and not args.ws_url.startswith(("ws://", "wss://")):
        raise ValueError("--ws-url must begin with ws:// or wss://")
    if args.state_root is not None and not args.state_root.is_dir():
        raise ValueError(f"state root does not exist: {args.state_root}")
    if args.run_dir is not None:
        if not args.run_dir.is_absolute() or not args.run_dir.name.startswith("guardian-pipeline-"):
            raise ValueError("run dir must be an absolute guardian-pipeline-* path")
        if not args.run_dir.parent.is_dir() or args.run_dir.is_symlink():
            raise ValueError("run dir parent must exist and run dir must not be a symlink")
        if args.state_root is not None and args.run_dir.parent.resolve() != args.state_root.resolve():
            raise ValueError("run dir must be directly under state root")
    if args.case_genesis_hash == "":
        raise ValueError("case genesis hash must not be empty")
    if args.case_db is not None:
        try:
            policy = json.loads(args.worker_policy.read_text())
        except (OSError, ValueError) as error:
            raise ValueError("case storage needs a readable worker policy") from error
        rpc_url = policy.get("rpc_url")
        if args.case_genesis_hash is None and (not isinstance(rpc_url, str) or not rpc_url):
            raise ValueError("case storage needs a nonempty rpc_url")
        if rpc_url is not None and not isinstance(rpc_url, str):
            raise ValueError("rpc_url must be a string or null")
        args.case_rpc_url = rpc_url or None
        webhook_url = policy.get("alert_webhook_url")
        if webhook_url is not None and not isinstance(webhook_url, str):
            raise ValueError("alert_webhook_url must be a string or null")
        args.case_webhook_url = webhook_url or None
        args.case_discord_url = os.environ.get("GUARDIAN_DISCORD_WEBHOOK_URL") or None
        if args.case_discord_url and args.case_webhook_url:
            raise ValueError("choose Discord or generic alert webhook, not both")
        if args.llm_discord and (not args.case_discord_url or not args.case_rpc_url):
            raise ValueError("--llm-discord requires Discord and a live case RPC")


class Supervisor:
    def __init__(self, args):
        self.args = args
        if args.run_dir is None:
            if args.state_root is None:
                self.run_dir = Path(tempfile.mkdtemp(prefix="guardian-pipeline-"))
            else:
                self.run_dir = args.state_root / "guardian-pipeline-current"
        else:
            self.run_dir = args.run_dir
        self.run_dir.mkdir(mode=0o700, exist_ok=True)
        metadata = self.run_dir.lstat()
        if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid()
                or metadata.st_mode & 0o077):
            raise ValueError("run dir must be a private directory owned by the current user")
        self.lock_fd = os.open(self.run_dir / "supervisor.lock", os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            os.close(self.lock_fd)
            raise ValueError("another supervisor is using this run dir") from error
        self.fifo = self.run_dir / "feed.fifo"
        self.log = (self.run_dir / "supervisor.jsonl").open("a", encoding="utf-8")
        self.stdout_available = True
        self.event("supervisor_started", pid=os.getpid(), pgid=os.getpgrp(),
                   run_dir=str(self.run_dir), fifo=str(self.fifo))
        if self.fifo.exists() or self.fifo.is_symlink():
            if not stat.S_ISFIFO(self.fifo.lstat().st_mode):
                raise ValueError("existing feed path is not a FIFO")
            self.fifo.unlink()
        os.mkfifo(self.fifo, 0o600)
        self.anchor = os.open(self.fifo, os.O_RDWR | os.O_NONBLOCK)
        self.stopping = False
        names = ("worker", "receiver")
        if args.case_db:
            names += ("cases",)
            if args.case_rpc_url:
                names += ("reinspect",)
            if args.case_webhook_url or args.case_discord_url:
                names += ("alerts",)
            if args.llm_discord:
                names += ("llm",)
        self.processes = dict.fromkeys(names)
        self.started_at = dict.fromkeys(names)
        self.failures = dict.fromkeys(names, 0)
        self.restart_at = dict.fromkeys(names, 0.0)
        self.worker_feed_session = None
        self.receiver_session = None
        self.receiver_ready_pending = False
        self.heartbeat_stamps = dict.fromkeys(("worker", "receiver"))
        self.heartbeat_progress_at = dict.fromkeys(("worker", "receiver"), 0.0)
        self.heartbeat_stale_killed = set()
        self.last_supervisor_heartbeat = 0.0

    def event(self, kind, **details):
        value = {"kind": kind, "observed_unix_ns": str(time.time_ns()), **details}
        line = json.dumps(value, separators=(",", ":"))
        self.log.write(line + "\n")
        self.log.flush()
        if self.stdout_available:
            try:
                print(line, flush=True)
            except BrokenPipeError:
                self.stdout_available = False
                try:
                    sys.stdout.close()
                except BrokenPipeError:
                    pass
                sys.stdout = open(os.devnull, "w", encoding="utf-8")

    def start(self, name):
        if name == "worker":
            command = [str(self.args.worker), str(self.args.worker_policy)]
            input_file = self.fifo.open("rb", buffering=0)
            output_file = (self.run_dir / "worker.log").open("ab", buffering=0)
            worker_env = os.environ.copy()
            worker_env["GUARDIAN_REPLAY_LOG_PATH"] = str(self.run_dir / "cancel-replay.jsonl")
            worker_env["GUARDIAN_ACTION_LOG_PATH"] = str(self.run_dir / "action-replay.jsonl")
            evidence_dir = self.run_dir / "evidence"
            evidence_dir.mkdir(mode=0o700, exist_ok=True)
            worker_env["GUARDIAN_EVIDENCE_DIR"] = str(evidence_dir)
            # A new worker must ignore ready markers buffered for its predecessor.
            session = secrets.token_hex(16)
            worker_env["GUARDIAN_FEED_SESSION"] = session
            worker_env["GUARDIAN_HEARTBEAT_PATH"] = str(self.run_dir / "worker.heartbeat")
            try:
                process = subprocess.Popen(command, stdin=input_file,
                                           stdout=output_file, stderr=subprocess.STDOUT,
                                           pass_fds=(self.lock_fd,), env=worker_env)
            finally:
                input_file.close()
                output_file.close()
            self.worker_feed_session = session
            self.receiver_ready_pending = True
        elif name == "receiver":
            receiver_session = secrets.token_hex(16)
            if self.args.ws_url is not None:
                command = [sys.executable, str(WS_RECEIVER),
                           "--ws-url", self.args.ws_url,
                           "--worker-policy", str(self.args.worker_policy)]
            else:
                command = [str(self.args.receiver)]
                if self.args.stream:
                    command.append("--stream")
                command.append(str(self.args.socket))
                if self.args.receiver_policy is not None:
                    command.append(str(self.args.receiver_policy))
            output_file = self.fifo.open("wb", buffering=0)
            error_file = (self.run_dir / "receiver.log").open("ab", buffering=0)
            receiver_env = {**os.environ,
                            "GUARDIAN_HEARTBEAT_PATH": str(self.run_dir / "receiver.heartbeat"),
                            "GUARDIAN_READY_PATH": str(self.run_dir / "receiver.ready"),
                            "GUARDIAN_RECEIVER_SESSION": receiver_session}
            try:
                process = subprocess.Popen(command, stdout=output_file,
                                           stderr=error_file,
                                           pass_fds=(self.lock_fd,), env=receiver_env)
            finally:
                output_file.close()
                error_file.close()
            self.receiver_session = receiver_session
        elif name == "cases":
            command = [sys.executable, str(CASE_STORE), "--db", str(self.args.case_db),
                       "follow", "--log", str(self.run_dir / "worker.log")]
            if self.args.case_genesis_hash:
                command += ["--genesis-hash", self.args.case_genesis_hash]
            else:
                command += ["--rpc-url", self.args.case_rpc_url]
            output_file = (self.run_dir / "cases.log").open("ab", buffering=0)
            try:
                process = subprocess.Popen(command, stdout=output_file,
                                           stderr=subprocess.STDOUT,
                                           pass_fds=(self.lock_fd,))
            finally:
                output_file.close()
        elif name == "reinspect":
            command = [sys.executable, str(CASE_STORE), "--db", str(self.args.case_db),
                       "reinspect", "--rpc-url", self.args.case_rpc_url]
            if self.args.case_genesis_hash:
                command += ["--genesis-hash", self.args.case_genesis_hash]
            output_file = (self.run_dir / "reinspect.log").open("ab", buffering=0)
            try:
                process = subprocess.Popen(command, stdout=output_file,
                                           stderr=subprocess.STDOUT,
                                           pass_fds=(self.lock_fd,))
            finally:
                output_file.close()
        elif name == "llm":
            command = [sys.executable, str(LLM_DISPATCH), "--db", str(self.args.case_db),
                       "--policy", str(self.args.worker_policy),
                       "--rpc-url", self.args.case_rpc_url]
            output_file = (self.run_dir / "llm.log").open("ab", buffering=0)
            try:
                process = subprocess.Popen(command, stdout=output_file,
                                           stderr=subprocess.STDOUT,
                                           pass_fds=(self.lock_fd,))
            finally:
                output_file.close()
        else:
            command = [sys.executable, str(CASE_STORE), "--db", str(self.args.case_db),
                       "deliver"]
            if self.args.case_discord_url:
                command.append("--discord")
            output_file = (self.run_dir / "alerts.log").open("ab", buffering=0)
            alert_env = {**os.environ}
            if self.args.case_discord_url:
                alert_env["GUARDIAN_DISCORD_WEBHOOK_URL"] = self.args.case_discord_url
            else:
                alert_env["GUARDIAN_ALERT_WEBHOOK_URL"] = self.args.case_webhook_url
            try:
                process = subprocess.Popen(command, stdout=output_file,
                                           stderr=subprocess.STDOUT,
                                           pass_fds=(self.lock_fd,), env=alert_env)
            finally:
                output_file.close()
        self.processes[name] = process
        self.started_at[name] = time.monotonic()
        if name in self.heartbeat_stamps:
            path = self.run_dir / f"{name}.heartbeat"
            try:
                self.heartbeat_stamps[name] = path.stat().st_mtime_ns
            except FileNotFoundError:
                self.heartbeat_stamps[name] = None
            self.heartbeat_progress_at[name] = self.started_at[name]
            self.heartbeat_stale_killed.discard(name)
        self.event("component_started", component=name, pid=process.pid)
        if name == "receiver":
            self.receiver_ready_pending = True

    def signal_receiver_ready(self):
        if (not self.receiver_ready_pending or self.worker_feed_session is None
                or self.receiver_session is None):
            return
        ready_path = self.run_dir / "receiver.ready"
        try:
            metadata = ready_path.lstat()
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                    or metadata.st_mode & 0o077
                    or ready_path.read_text() != self.receiver_session):
                return
        except (FileNotFoundError, OSError):
            return
        marker = ("\n" + json.dumps({"kind": "receiver_ready",
                                     "feed_session": self.worker_feed_session,
                                     "receiver_session": self.receiver_session},
                                    separators=(",", ":")) + "\n").encode()
        try:
            written = os.write(self.anchor, marker)
            if written != len(marker):
                raise OSError("receiver-ready marker was only partly written")
        except OSError:
            # The FIFO may be full. Leave the worker disconnected and retry.
            return
        self.receiver_ready_pending = False
        self.event("receiver_ready_signaled")

    def signal_receiver_down(self):
        # The leading newline separates a torn receiver line from the marker.
        # This stays atomic below PIPE_BUF.
        self.receiver_ready_pending = False
        marker = ("\n" + json.dumps({"kind": "receiver_down",
                              "receiver_session": self.receiver_session,
                              "feed_health": {"status": "degraded"}},
                             separators=(",", ":")) + "\n").encode()
        try:
            written = os.write(self.anchor, marker)
            if written != len(marker):
                raise OSError("receiver-down marker was only partly written")
        except OSError as error:
            # A full or broken FIFO cannot carry the signal. A restarted worker
            # rejects buffered ready markers from its predecessor.
            self.event("receiver_down_signal_failed", error=str(error))
            worker = self.processes.get("worker")
            if worker is not None and worker.poll() is None:
                worker.kill()
        else:
            self.event("receiver_down_signaled")

    def check_exits(self):
        now = time.monotonic()
        for name in self.processes:
            process = self.processes[name]
            if process is not None:
                code = process.poll()
                if code is None:
                    continue
                runtime = now - self.started_at[name]
                self.failures[name] = 0 if runtime >= 30 else self.failures[name]
                self.failures[name] += 1
                delay = min(0.25 * (2 ** min(self.failures[name] - 1, 5)), 5.0)
                self.restart_at[name] = now + delay
                self.processes[name] = None
                self.event("component_exited", component=name, pid=process.pid,
                           exit_code=code, restart_delay_ms=round(delay * 1000))
                if name == "receiver":
                    self.signal_receiver_down()
            if self.processes[name] is None and now >= self.restart_at[name]:
                try:
                    self.start(name)
                except OSError as error:
                    self.failures[name] += 1
                    delay = min(0.25 * (2 ** min(self.failures[name] - 1, 5)), 5.0)
                    self.restart_at[name] = now + delay
                    self.event("component_start_failed", component=name,
                               error=str(error), restart_delay_ms=round(delay * 1000))
        receiver = self.processes.get("receiver")
        worker = self.processes.get("worker")
        if (receiver is not None and receiver.poll() is None
                and worker is not None and worker.poll() is None):
            self.signal_receiver_ready()

    def check_heartbeats(self):
        now = time.monotonic()
        for name in ("worker", "receiver"):
            process = self.processes.get(name)
            if process is None or process.poll() is not None or name in self.heartbeat_stale_killed:
                continue
            path = self.run_dir / f"{name}.heartbeat"
            try:
                metadata = path.lstat()
                stamp = metadata.st_mtime_ns if (stat.S_ISREG(metadata.st_mode)
                                                and metadata.st_uid == os.getuid()) else None
            except FileNotFoundError:
                stamp = None
            if stamp is not None and stamp != self.heartbeat_stamps[name]:
                self.heartbeat_stamps[name] = stamp
                self.heartbeat_progress_at[name] = now
            if now - self.heartbeat_progress_at[name] < self.args.heartbeat_timeout_secs:
                continue
            self.heartbeat_stale_killed.add(name)
            self.event("component_heartbeat_stale", component=name, pid=process.pid,
                       silent_ms=round((now - self.heartbeat_progress_at[name]) * 1000))
            if name == "receiver":
                # Tell the worker the feed is down before replacing the receiver.
                self.signal_receiver_down()
            process.kill()

    def shutdown(self):
        self.stopping = True
        for name, process in self.processes.items():
            if process is not None and process.poll() is None:
                process.terminate()
        for name, process in self.processes.items():
            if process is None:
                continue
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            self.event("component_stopped", component=name, pid=process.pid,
                       exit_code=process.returncode)
        os.close(self.anchor)
        self.fifo.unlink(missing_ok=True)
        self.event("supervisor_stopped")
        self.log.close()
        os.close(self.lock_fd)

    def run(self):
        try:
            self.start("worker")
            self.start("receiver")
            if self.args.case_db is not None:
                self.start("cases")
                if self.args.case_webhook_url or self.args.case_discord_url:
                    self.start("alerts")
                if self.args.llm_discord:
                    self.start("llm")
            while not self.stopping:
                self.check_exits()
                self.check_heartbeats()
                if time.monotonic() - self.last_supervisor_heartbeat >= 1:
                    self.event("supervisor_heartbeat", pid=os.getpid())
                    self.last_supervisor_heartbeat = time.monotonic()
                time.sleep(POLL_SECONDS)
        finally:
            self.shutdown()


def main():
    args = arguments()
    try:
        check_inputs(args)
    except ValueError as error:
        raise SystemExit(str(error)) from error
    old_umask = os.umask(0o077)
    try:
        try:
            supervisor = Supervisor(args)
        except ValueError as error:
            raise SystemExit(str(error)) from error
        signal.signal(signal.SIGINT, lambda _signum, _frame: setattr(supervisor, "stopping", True))
        signal.signal(signal.SIGTERM, lambda _signum, _frame: setattr(supervisor, "stopping", True))
        supervisor.run()
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    main()
