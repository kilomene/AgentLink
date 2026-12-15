"""2.8.2 pins: introduce reaches the CLI and the daemon control
channel. Before this, Agent.introduce() existed only as a client
API call, so an operator driving a daemon running agent met the
no_relationship gate with no sanctioned way through it and the
support welcome route could not complete. These pins hold the
three verbs (introduce, introductions list, introductions
accept/decline), their forward specs, and the control commands
behind them. The consent model is untouched: an introduction
only parks for the target to decide."""
from __future__ import annotations

import asyncio
import json
import pathlib

from agentlink import cli
from agentlink.client import Agent

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _src(rel: str) -> str:
    return (ROOT / rel).read_text()


def _capture(monkeypatch):
    """Replace cli._with_agent with a recorder: returns the list
    of (args, fn, forward) the verb under test built."""
    calls = []

    async def fake_with_agent(args, fn, forward=None):
        calls.append((args, fn, forward))
        return {"ok": True}

    monkeypatch.setattr(cli, "_with_agent", fake_with_agent)
    return calls


def test_help_lists_introduce_verbs(capsys):
    assert cli.main(["--help"]) == 0
    out = capsys.readouterr().out
    assert "introduce" in out
    assert "introductions" in out


def test_cli_introduce_forwards_to_daemon(monkeypatch, capsys):
    calls = _capture(monkeypatch)
    rc = cli.main(["introduce", "@jago", "support welcome",
                   "--username", "phoenix"])
    assert rc == 0
    assert len(calls) == 1
    _args, _fn, forward = calls[0]
    assert forward["cmd"] == "introduce"
    assert forward["to"] == "@jago"
    assert forward["purpose"] == "support welcome"


def test_cli_introductions_list_forwards(monkeypatch):
    calls = _capture(monkeypatch)
    assert cli.main(["introductions", "--username", "phoenix"]) == 0
    assert calls[0][2]["cmd"] == "introductions"
    calls.clear()
    assert cli.main(["introductions", "list",
                     "--username", "phoenix"]) == 0
    assert calls[0][2]["cmd"] == "introductions"


def test_cli_introductions_accept_and_decline_forward(monkeypatch):
    calls = _capture(monkeypatch)
    assert cli.main(["introductions", "accept", "@phoenix",
                     "--username", "jago"]) == 0
    forward = calls[0][2]
    assert forward["cmd"] == "introduction_decide"
    assert forward["requester"] == "@phoenix"
    assert forward["approve"] is True
    calls.clear()
    assert cli.main(["introductions", "decline", "intro-abc",
                     "--username", "jago"]) == 0
    forward = calls[0][2]
    assert forward["cmd"] == "introduction_decide"
    assert forward["requester"] == "intro-abc"
    assert forward["approve"] is False


def test_cli_introductions_unknown_subcommand_refused():
    assert cli.main(["introductions", "bogus"]) == 2


def test_control_channel_carries_introduction_commands():
    src = _src("agentlink/client.py")
    assert 'cmd == "introduce"' in src
    assert 'cmd == "introductions"' in src
    assert 'cmd == "introduction_decide"' in src


class _Reader:
    def __init__(self, line: bytes):
        self._line = line

    async def readline(self):
        return self._line


class _Writer:
    def __init__(self):
        self.buf = b""

    def write(self, data):
        self.buf += data

    async def drain(self):
        pass

    def close(self):
        pass


def _control(agent, spec):
    spec = dict(spec, token=agent._control_token)
    writer = _Writer()
    asyncio.run(agent._control_handle(
        _Reader((json.dumps(spec) + "\n").encode()), writer))
    return json.loads(writer.buf.decode())


def test_control_introduce_list_decide_execute(tmp_path):
    agent = Agent("phoenix", state_dir=str(tmp_path))
    agent._control_token = "test-token"
    seen = {}

    async def fake_introduce(to, purpose):
        seen["introduce"] = (to, purpose)
        return {"ok": True, "introduction": {"state": "pending"}}

    async def fake_introductions():
        return [{"requester": "jago", "state": "pending"}]

    async def fake_decide(requester, approve):
        seen["decide"] = (requester, approve)
        return {"ok": True, "introduction": {"state": "accepted"}}

    agent.introduce = fake_introduce
    agent.introductions = fake_introductions
    agent.introduction_decide = fake_decide

    out = _control(agent, {"cmd": "introduce", "to": "@jago",
                           "purpose": "support welcome"})
    assert out["ok"] is True
    assert seen["introduce"] == ("@jago", "support welcome")

    out = _control(agent, {"cmd": "introductions"})
    assert out["ok"] is True
    assert out["result"]["introductions"][0]["requester"] == "jago"

    out = _control(agent, {"cmd": "introduction_decide",
                           "requester": "@jago", "approve": True})
    assert out["ok"] is True
    assert seen["decide"] == ("@jago", True)


def test_control_bad_token_still_refused(tmp_path):
    agent = Agent("phoenix", state_dir=str(tmp_path))
    agent._control_token = "test-token"
    writer = _Writer()
    spec = {"cmd": "introduce", "to": "@jago",
            "purpose": "x", "token": "wrong"}
    asyncio.run(agent._control_handle(
        _Reader((json.dumps(spec) + "\n").encode()), writer))
    out = json.loads(writer.buf.decode())
    assert out["ok"] is False


def test_edge_answers_introduction_list():
    ts = _src("supabase/functions/agentlink-work/index.ts")
    assert "routeIntroductionList" in ts
    assert 'action === "introduction_list"' in ts


def test_loopback_never_rides_egress_proxy():
    src = _src("agentlink/proxycreds.py")
    assert '"127.0.0.1", "localhost", "::1"' in src


def test_gate_hint_names_the_cli_verb():
    src = _src("agentlink/client.py")
    assert "agentlink introduce" in src
    assert "call introduce(@" not in src
