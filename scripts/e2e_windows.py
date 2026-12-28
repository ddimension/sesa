#!/usr/bin/env python3
"""End-to-end scenarios of the Windows programs (sesad.exe, sesa.exe) with the mock backend.

One driver for both environments, so that what runs on real Windows is what was tried locally:
`scripts/e2e-wine.sh` (Linux, wine) and `scripts/e2e-windows.ps1` (Windows CI). Do not call it
against a daemon or a profile you use: it writes a configuration below --appdata and starts
`sesad --mock`. Dummy data only. Prints PASS / FAIL / SKIP per check, exit 1 on any FAIL.

The approvals are given by the CLI approver in its test mode (`[approver] cli_presence = "off"`).
"""

import argparse
import json
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

# The dummy values of the mock backend (crates/sesad/src/accounts.rs).
MASTER_PASSWORD = "mock-master-password"
PASSWORD = "s3cr3t-demo-pw"
RO_PASSWORD = "ro-secret-pw-789"
ORG_PASSWORD = "org-secret-pw-456"
PEM_LINE = "ZHVtbXktY2VydC1saW5lLW9uZS0wMDAx"
CONCEALED = "<concealed by sesa>"

CONFIG = """\
[[instance]]
id = "mock"
url = "https://mock.invalid"

[[account]]
id = "mock"
instance = "mock"
email = "mock@example.invalid"
auth = "password"
default = true

# Test mode: the CLI approves without a presence check and without Windows Hello.
[approver]
cli = true
cli_presence = "off"
hello_confirm = false

[exec]
shell = "{shell}"
"""


class Results:
    def __init__(self):
        self.passed = self.failed = self.skipped = 0

    def check(self, name, ok, detail=""):
        if ok:
            self.passed += 1
            print(f"PASS  {name}", flush=True)
        else:
            self.failed += 1
            print(f"FAIL  {name}", flush=True)
            if detail:
                print("      " + str(detail).strip().replace("\n", "\n      ")[:3000], flush=True)
        return ok

    def skip(self, name, why):
        self.skipped += 1
        print(f"SKIP  {name}: {why}", flush=True)


R = Results()


class Out:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err

    def __str__(self):
        return f"rc={self.rc}\nstdout: {self.out}\nstderr: {self.err}"


class Env:
    def __init__(self, a):
        self.wine = a.wine
        self.bin = Path(a.bin).resolve()
        self.work = Path(a.work).resolve()
        self.proj = self.work / "proj"
        self.proj.mkdir(parents=True, exist_ok=True)
        self.appdata = Path(a.appdata).resolve()
        self.localappdata = Path(a.localappdata).resolve()
        self.env = dict(os.environ)
        for k in [k for k in self.env if k.upper().startswith("SESA_")]:
            del self.env[k]
        self.env["SESA_NO_AUTOSTART"] = "1"
        if not self.wine:  # wine takes them from its own registry
            self.env["APPDATA"] = str(self.appdata)
            self.env["LOCALAPPDATA"] = str(self.localappdata)
        self.config = self.appdata / "sesa" / "config.toml"

    def argv(self, program, args):
        exe = str(self.bin / f"{program}.exe")
        return (["wine", exe] if self.wine else [exe]) + list(args)

    def winpath(self, p):
        """A host path as the Windows programs see it."""
        return "Z:" + str(p).replace("/", "\\") if self.wine else str(p)

    def run(self, program, args, stdin=None, timeout=90, env=None):
        p = self.popen(program, args, env=env, stdin=subprocess.PIPE if stdin else subprocess.DEVNULL)
        return finish(p, stdin, timeout)

    def popen(self, program, args, env=None, stdin=subprocess.DEVNULL):
        return subprocess.Popen(
            self.argv(program, args),
            cwd=self.proj,
            env={**self.env, **(env or {})},
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def sesa(self, *args, **kw):
        return self.run("sesa", args, **kw)

    def write_config(self, shell):
        self.config.parent.mkdir(parents=True, exist_ok=True)
        self.config.write_text(CONFIG.format(shell=shell), encoding="utf-8")


def finish(p, stdin=None, timeout=90):
    try:
        out, err = p.communicate(stdin.encode() if stdin else None, timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
        err += f"\n[killed after {timeout} s]".encode()
    return Out(p.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"))


def pending(run):
    """The pending requests; `run(*args)` is `sesa` of the daemon (or hub) to ask."""
    o = run("pending", "--json")
    if o.rc != 0:
        return []
    try:
        return json.loads(o.out[o.out.index("[") :])
    except (ValueError, json.JSONDecodeError):
        return []


def host_pattern(r, host):
    """`--command-pattern` "this host" for a pending ssh request: a grant for an ssh command
    string must be bound to a host or command (ADR 0038), like the GUI's default choice."""
    kind = r.get("kind") if isinstance(r.get("kind"), dict) else r
    cmd = (kind.get("command") or "").strip()
    i = cmd.find(f" {host} ")
    return ["--command-pattern", f"{cmd[:i + len(host) + 1]} *"] if cmd.startswith("ssh ") and i > 0 else []


def approve_while(env, busy, decide_args=(), run=None, limit=90):
    """Approves what becomes pending while `busy()`; returns the number of decisions."""
    run = run or env.sesa
    done, end = set(), time.time() + limit
    while busy() and time.time() < end:
        for r in pending(run):
            if r["id"] not in done:
                extra = decide_args(r) if callable(decide_args) else decide_args
                o = run("decide", r["id"], "--approve", "--duration", "1h", "--renew", "1h", *extra)
                if o.rc != 0:
                    print(f"      decide failed: {o}", flush=True)
                done.add(r["id"])
        time.sleep(0.3)
    return len(done)


def approved(env, args, decide_args=()):
    """`sesa ARGS` of the agent, with the approval it asks for."""
    p = env.popen("sesa", args)
    result = {}
    t = threading.Thread(target=lambda: result.update(o=finish(p, timeout=120)))
    t.start()
    n = approve_while(env, t.is_alive, decide_args)
    t.join()
    o = result["o"]
    o.approvals = n
    return o


def grant_of(o):
    m = re.search(r"sesa: grant ([0-9a-f-]{36})", o.err)
    return m.group(1) if m else None


class Daemon:
    def __init__(self, env):
        self.env = env
        self.log = env.work / "sesad.log"
        with self.log.open("ab") as f:
            self.p = subprocess.Popen(
                env.argv("sesad", ["--mock"]),
                cwd=env.work,
                env=env.env,
                stdin=subprocess.DEVNULL,
                stdout=f,
                stderr=f,
            )

    def wait_up(self):
        for _ in range(60):
            if self.p.poll() is not None:
                return False
            if self.env.sesa("daemon", "status", timeout=30).rc == 0:
                return True
            time.sleep(0.5)
        return False

    def stop(self):
        if self.p.poll() is None:
            self.p.kill()
            self.p.wait(timeout=30)


class Mcp:
    """`sesa mcp` as a JSON-RPC server on stdio."""

    def __init__(self, env):
        self.env = env
        self.p = env.popen("sesa", ["mcp", "--agent", "e2e"], stdin=subprocess.PIPE)
        self.q = queue.Queue()
        self.err = []
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=lambda: self.err.extend(self.p.stderr), daemon=True).start()
        self.n = 0

    def _read(self):
        for line in self.p.stdout:
            self.q.put(line)

    def send(self, msg):
        self.p.stdin.write((json.dumps(msg) + "\n").encode())
        self.p.stdin.flush()

    def call(self, method, params, timeout=90):
        self.n += 1
        self.send({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params})
        end = time.time() + timeout
        while time.time() < end:
            try:
                m = json.loads(self.q.get(timeout=1))
            except queue.Empty:
                if self.p.poll() is not None:
                    break
                continue
            except json.JSONDecodeError as e:
                return {"error": f"not JSON on stdout: {e}"}
            if m.get("id") == self.n:
                return m
        return {"error": "no answer: " + b"".join(self.err).decode("utf-8", "replace")}

    def start(self):
        r = self.call(
            "initialize",
            {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}},
        )
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return r

    def tools(self):
        r = self.call("tools/list", {})
        return {t["name"]: t for t in r.get("result", {}).get("tools", [])}

    def run_with_secrets(self, grant, command):
        return self.call(
            "tools/call",
            {"name": "run_with_secrets", "arguments": {"grant": grant, "command": command, "reason": "e2e"}},
        )

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            self.p.kill()


def leftovers(env):
    """Files that are still in the private temporary directory of sesa."""
    tmp = env.localappdata / "sesa" / "tmp"
    return [str(p) for p in tmp.rglob("*") if p.is_file()] if tmp.exists() else []


def scenarios(env, a):
    env.write_config("cmd")
    daemon = Daemon(env)
    try:
        if not R.check("daemon starts and answers on the named pipe (daemon status)", daemon.wait_up(),
                       daemon.log.read_text(errors="replace")):
            return
        o = env.sesa("status")
        R.check("sesa status lists the mock account", o.rc == 0 and re.search(r"^mock\s", o.out, re.M), o)

        o = env.run("sesad", ["--mock"], timeout=30)
        R.check("a second sesad is refused", o.rc != 0 and "already answers" in o.err + o.out, o)
        R.check("... and the first keeps serving", env.sesa("daemon", "status").rc == 0)

        o = env.sesa("login", "mock", "--password-stdin", stdin=MASTER_PASSWORD + "\n")
        R.check("login to the mock account", o.rc == 0, o)

        # pairing
        o = approved(env, ["pair", "--name", "e2e"])
        key = env.appdata / "sesa" / "agents" / "e2e.key"
        if not R.check("agent pairing approved by the CLI approver, key file written",
                       o.rc == 0 and o.approvals == 1 and key.is_file(), o):
            return
        run_scenarios(env)
        mcp_scenarios(env)
        if a.linux_bin and a.fake_ssh and env.wine:
            link_scenario(env, Path(a.linux_bin), Path(a.fake_ssh))
            daemon.stop()
            daemon = Daemon(env)  # for the scenarios that follow
            daemon.wait_up()
        else:
            R.skip("stdio link to a Linux hub", "wine only (needs a Linux `sesa link-stdio` to run next to it)")

        if a.ssh_host:
            ssh_scenario(env, a.ssh_host)
        else:
            R.skip("sesa ssh", "no ssh server given (--ssh-host)")

        o = env.sesa("daemon", "reload")
        R.check("sesa daemon reload", o.rc == 0, o)
        o = env.sesa("daemon", "stop")
        stopped = o.rc == 0
        try:
            daemon.p.wait(timeout=30)
        except subprocess.TimeoutExpired:
            stopped = False
        R.check("sesa daemon stop ends sesad", stopped, o)
        o = env.sesa("daemon", "status")
        R.check("daemon status reports that sesad is gone (exit 4)", o.rc == 4, o)
    finally:
        daemon.stop()


def run_args(item, mapping, *rest, flag="--map"):
    return ["run", "--agent", "e2e", "--item", item, flag, mapping, "--reason", "e2e", *rest]


def run_scenarios(env):
    o = approved(env, run_args("demo-login", "DEMO_PW=password", "--", "cmd", "/c", "echo got=%DEMO_PW%"))
    R.check("run: secret injected as environment variable and masked in the output",
            o.rc == 0 and f"got={CONCEALED}" in o.out and PASSWORD not in o.out + o.err, o)

    o = approved(env, run_args("demo-login", "DEMO_PW=password", "--", "cmd", "/c", "exit 7"))
    R.check("run: exit code of the command is passed on", o.rc == 7, o)

    # grants: remember, reuse by id, revoke
    o = approved(env, run_args("readonly-item", "RO_PW=password", "--", "cmd", "/c", "echo first %RO_PW%"))
    gid = grant_of(o)
    R.check("grant: approval gives a grant id", o.rc == 0 and gid and CONCEALED in o.out, o)
    if gid:
        reuse = ["run", "--agent", "e2e", "--grant", gid, "--no-wait", "--", "cmd", "/c", "echo again %RO_PW%"]
        o = env.sesa(*reuse)
        R.check("grant: reused by id without a new approval",
                o.rc == 0 and f"again {CONCEALED}" in o.out and RO_PASSWORD not in o.out + o.err, o)
        o = env.sesa("revoke", gid)
        R.check("grant: revoke", o.rc == 0, o)
        o = env.sesa(*reuse)
        R.check("grant: a revoked grant is refused", o.rc != 0 and "again" not in o.out, o)

    # files
    o = approved(env, run_args("files-demo", "CERT=attachment:dummy.pem", "--", "cmd", "/c",
                               "echo path=%CERT% & type %CERT%", flag="--file"))
    R.check("run --file: the command reads the file, its content is masked",
            o.rc == 0 and "path=" in o.out and CONCEALED in o.out and PEM_LINE not in o.out + o.err, o)
    R.check("run --file: the private file is removed afterwards", not leftovers(env), leftovers(env))

    (env.proj / "app.tpl").write_text("password={{ DEMO_PW }}\n", encoding="utf-8")
    o = approved(env, run_args("demo-login", "DEMO_PW=password", "--render", "app.tpl", "--",
                               "cmd", "/c", "type", "{{file:app.tpl}}"))
    R.check("run --render: template rendered into a private file, output masked",
            o.rc == 0 and f"password={CONCEALED}" in o.out and PASSWORD not in o.out + o.err, o)
    R.check("run --render: the rendered file is removed afterwards", not leftovers(env), leftovers(env))

    o = approved(env, run_args("org-item", "ORG_PW=password", "--", "cmd", "/c", "echo marker-%ORG_PW% & exit 5"),
                 decide_args=["--output-mode", "exit-code-only"])
    R.check("output mode exit-code-only: exit code, no output",
            o.rc == 5 and "marker-" not in o.out and ORG_PASSWORD not in o.out + o.err, o)


def demo_grant(env):
    o = approved(env, run_args("demo-login", "DEMO_PW=password", "--", "cmd", "/c", "exit 0"))
    return grant_of(o)


def shell_note(tool):
    return tool.get("description", "").split("write its syntax")[0]


def mcp_call(env, grant, command, expect):
    """One MCP session: `command` must print `expect` (with the secret masked)."""
    m = Mcp(env)
    try:
        m.start()
        r = m.run_with_secrets(grant, command)
        text = json.dumps(r)
        ok = "result" in r and not r["result"].get("isError") and expect in text and PASSWORD not in text
        if not ok:  # what the server and the daemon said meanwhile
            log = (env.work / "sesad.log").read_text(errors="replace").splitlines()[-15:]
            stderr = b"".join(m.err).decode("utf-8", "replace")
            text += f"\nmcp stderr: {stderr}\nsesad log:\n" + "\n".join(log)
        return ok, text
    finally:
        m.close()


def mcp_scenarios(env):
    grant = demo_grant(env)
    if not R.check("MCP: a grant for the calls", bool(grant)):
        return
    m = Mcp(env)
    try:
        r = m.start()
        R.check("MCP: initialize", r.get("result", {}).get("serverInfo") is not None, r)
        tools = m.tools()
        R.check("MCP: tools/list has the ssh tools",
                all(n in tools for n in ("run_with_secrets", "ssh_exec", "ssh_copy", "ssh_su_exec", "list_hosts")),
                sorted(tools))
        d = tools.get("run_with_secrets", {}).get("description", "")
        R.check("MCP: the tool description names the Windows shell (cmd)",
                d.startswith("WINDOWS:") and "cmd" in shell_note(tools.get("run_with_secrets", {})), d[:300])
    finally:
        m.close()
    ok, text = mcp_call(env, grant, "echo mcp=%DEMO_PW%", f"mcp={CONCEALED}")
    R.check('MCP: run_with_secrets with shell = "cmd", output masked', ok, text)

    # `auto`: Git Bash if installed for all users (CI runner), else cmd (wine)
    set_shell(env, "auto")
    m = Mcp(env)
    try:
        m.start()
        note = shell_note(m.tools().get("run_with_secrets", {}))
    finally:
        m.close()
    bash = "bash" in note
    if not env.wine:
        R.check('[exec] shell = "auto" picks Git Bash', bash, note)
    command = 'printf "auto=%s\\n" "$DEMO_PW"' if bash else "echo auto=%DEMO_PW%"
    ok, text = mcp_call(env, grant, command, f"auto={CONCEALED}")
    R.check(f'[exec] shell = "auto" runs a command string ({"bash" if bash else "cmd"})', ok, text)

    if env.wine:
        R.skip('[exec] shell = "powershell"', "wine has only a PowerShell stub")
    else:
        set_shell(env, "powershell")
        ok, text = mcp_call(env, grant, 'Write-Output "ps=$env:DEMO_PW"', f"ps={CONCEALED}")
        R.check('[exec] shell = "powershell" runs a command string', ok, text)
    set_shell(env, "cmd")


def set_shell(env, shell):
    """`exec.shell` is a guarded setting: reload, then accept what the daemon holds."""
    env.write_config(shell)
    env.sesa("daemon", "reload")
    time.sleep(1)
    env.sesa("config", "accept", "--yes")


def ssh_scenario(env, host):
    """`sesa ssh` to a real sshd with the key in the user's ssh-agent (set up by e2e-windows.ps1)."""
    base = ["ssh", "--agent", "e2e", "--reason", "e2e", host, "--"]
    o = approved(env, [*base, "echo", "sesa-ssh-ok"])
    R.check("sesa ssh: an approved command runs on the host", o.rc == 0 and "sesa-ssh-ok" in o.out and o.approvals, o)
    o = approved(env, [*base, "exit", "9"])
    R.check("sesa ssh: the remote exit code is passed on", o.rc == 9, o)
    # a Windows host with `cmd` as login shell (R1): the runs above recorded the shell, so a
    # secret and a rendered file travel through the PowerShell wrapper without --shell
    (env.proj / "cfg.tpl").write_text("password={{ SSH_SECRET }}\n", encoding="utf-8")
    o = approved(env, ["ssh", "--agent", "e2e", "--reason", "e2e", "--item", "demo-login",
                       "--map", "SSH_SECRET=password", "--render", "cfg.tpl", host, "--",
                       "echo value=%SSH_SECRET%& type {{file:cfg.tpl}}"],
                 decide_args=lambda r: host_pattern(r, host))
    R.check("sesa ssh: a secret and a file reach a cmd host, masked",
            o.rc == 0 and "value=<concealed by sesa>" in o.out
            and "password=<concealed by sesa>" in o.out, o)


class SshServer:
    """The other side of scripts/e2e/fake_ssh.rs: runs the remote command on the connection."""

    def __init__(self, linux, env, cwd, log):
        self.linux, self.env, self.cwd, self.log = linux, env, cwd, log
        self.children = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.addr = f"127.0.0.1:{self.sock.getsockname()[1]}"
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            line = b""
            while not line.endswith(b"\n"):  # byte by byte: the link protocol follows
                c = conn.recv(1)
                if not c:
                    break
                line += c
            at, *args = line.decode().rstrip("\n").split("\t")
            with self.log.open("a") as f:
                f.write(" ".join(args) + "\n")
            remote = args[int(at) + 2 :]
            if remote[:1] == ["sesa"]:
                self.children.append(subprocess.Popen(
                    [str(self.linux / "sesa"), *remote[1:]], cwd=self.cwd, env=self.env,
                    stdin=conn.fileno(), stdout=conn.fileno(), stderr=subprocess.DEVNULL))
            conn.close()

    def close(self):
        self.sock.close()
        for p in self.children:
            p.kill()


def link_scenario(env, linux, fake_ssh):
    """A Windows desktop attaches a Linux hub over a stdio link; a fake ssh is the transport.
    Stops the desktop daemon at the end."""
    name = "stdio link: the Windows desktop approves for a Linux hub"
    hub = env.work / "hub"
    shutil.rmtree(hub, ignore_errors=True)
    for d in ("config/sesa", "state", "run", "home", "proj"):
        (hub / d).mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(hub / "run", 0o700)
    cfg = hub / "config/sesa/config.toml"
    base = CONFIG.format(shell="auto") + "\n[hub]\ndesktop = true\n"
    cfg.write_text(base, encoding="utf-8")
    henv = {k: v for k, v in env.env.items() if not k.startswith(("SESA_", "XDG_", "WINE"))}
    henv.update(
        HOME=str(hub / "home"),
        XDG_CONFIG_HOME=str(hub / "config"),
        XDG_STATE_HOME=str(hub / "state"),
        XDG_RUNTIME_DIR=str(hub / "run"),
        SESA_NO_AUTOSTART="1",
        SESA_KEYRING="off",
    )

    def native(*args, timeout=60, stdin=None):
        p = subprocess.Popen([str(linux / "sesa"), *args], cwd=hub / "proj", env=henv,
                             stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return finish(p, stdin, timeout)

    log = (hub / "sesad.log").open("wb")
    hubd = subprocess.Popen([str(linux / "sesad"), "--mock"], cwd=hub, env=henv, stdout=log, stderr=log)
    ssh_log = hub / "ssh.log"
    server = SshServer(linux, henv, hub / "proj", ssh_log)
    try:
        for _ in range(60):
            if native("daemon", "status").rc == 0:
                break
            time.sleep(0.25)
        o = native("login", "mock", "--password-stdin", stdin=MASTER_PASSWORD + "\n")
        sock = hub / "run/sesa/approver.sock"
        if not R.check("stdio link: a Linux hub (sesad --mock, [hub]) runs next to it", o.rc == 0 and sock.exists(),
                       f"{o}\n{(hub / 'sesad.log').read_text(errors='replace')}"):
            return
        # the daemon takes SESA_HUB_SSH at its start: restart it with the fake ssh
        env.env["SESA_HUB_SSH"] = env.winpath(fake_ssh)
        env.env["SESA_E2E_SSH_ADDR"] = server.addr
        env.sesa("daemon", "stop")
        desk = Daemon(env)
        if not R.check("stdio link: desktop daemon restarted with SESA_HUB_SSH", desk.wait_up()):
            return
        env.sesa("login", "mock", "--password-stdin", stdin=MASTER_PASSWORD + "\n")
        o = env.sesa("hub", "attach", "hub1", "--ssh", "e2e@hubhost", "--socket-path", str(sock),
                     "--approver-name", "desk-e2e", "--yes")
        m = re.search(r"ssh-ed25519 [A-Za-z0-9+/=]+", o.out + o.err)
        if not R.check("stdio link: sesa hub attach prints the approver key", o.rc == 0 and m, o):
            return
        cfg.write_text(base + f'\n[[hub.approver]]\nname = "desk-e2e"\npubkey = "{m.group(0)}"\n', encoding="utf-8")
        native("daemon", "reload")
        time.sleep(1)
        native("config", "accept", "--yes")
        state = ""
        for _ in range(60):
            state = env.sesa("hub", "targets").out
            if "attached" in state:
                break
            time.sleep(1)
        if not R.check("stdio link: the hub is attached", "attached" in state,
                       f"{state}\n{ssh_log.read_text(errors='replace') if ssh_log.exists() else 'ssh never ran'}\n"
                       f"{(hub / 'sesad.log').read_text(errors='replace')}\n{env.work.joinpath('sesad.log').read_text(errors='replace')}"):
            return
        args = ssh_log.read_text(errors="replace")
        R.check("stdio link: ssh runs `sesa link-stdio --mode connect`, without forwards",
                "sesa link-stdio --mode connect" in args and " -L " not in args and " -R " not in args, args)
        p = subprocess.Popen([str(linux / "sesa"), "pair", "--name", "ci"], cwd=hub / "proj", env=henv,
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        n = approve_while(env, lambda: p.poll() is None, run=lambda *x: env.sesa("--hub", "hub1", *x), limit=60)
        o = finish(p, timeout=10)
        R.check(name, o.rc == 0 and n == 1, o)
    finally:
        env.env.pop("SESA_HUB_SSH", None)
        env.env.pop("SESA_E2E_SSH_ADDR", None)
        env.sesa("daemon", "stop")
        server.close()
        hubd.kill()
        hubd.wait(timeout=30)
        log.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bin", required=True, help="directory with sesa.exe and sesad.exe")
    ap.add_argument("--work", required=True, help="scratch directory (project, logs)")
    ap.add_argument("--appdata", required=True, help="%%APPDATA%% of the run")
    ap.add_argument("--localappdata", required=True, help="%%LOCALAPPDATA%% of the run")
    ap.add_argument("--wine", action="store_true", help="run the programs with wine")
    ap.add_argument("--linux-bin", help="directory with the Linux sesa and sesad (stdio link, wine only)")
    ap.add_argument("--fake-ssh", help="the built scripts/e2e/fake_ssh.rs (stdio link, wine only)")
    ap.add_argument("--ssh-host", help="host with a running sshd that the user's ssh-agent can log in to")
    a = ap.parse_args()
    env = Env(a)
    try:
        scenarios(env, a)
    finally:
        env.sesa("daemon", "stop", timeout=30)
    print(f"== {R.passed} passed, {R.failed} failed, {R.skipped} skipped")
    sys.exit(1 if R.failed or not R.passed else 0)


if __name__ == "__main__":
    main()
