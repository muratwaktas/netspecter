"""
Unit and integration tests for NetSpecter Reverse Shell Generator, Polyglots & Listener Suite.
"""

from __future__ import annotations

import asyncio

import pytest
from typer.testing import CliRunner

from netspecter.cli.commands.payload import app as payload_cli_app
from netspecter.exploit.payloads import (
    BUILTIN_POLYGLOTS,
    EncodingType,
    EvasionEncoder,
    PayloadRequest,
    PolyglotCategory,
    ReverseShellGenerator,
    ShellLanguage,
    ShellListenerManager,
    ShellPlatform,
    ShellSessionStatus,
    ShellType,
)

runner = CliRunner()


def test_reverse_shell_generation_bash() -> None:
    req = PayloadRequest(
        lhost="192.168.1.100",
        lport=4444,
        language=ShellLanguage.BASH,
        platform=ShellPlatform.LINUX,
        shell_type=ShellType.REVERSE_TCP,
        encoding=EncodingType.RAW,
        shell_binary="/bin/bash",
    )
    res = ReverseShellGenerator.generate(req)
    assert "192.168.1.100" in res.raw_payload
    assert "4444" in res.raw_payload
    assert "/dev/tcp/192.168.1.100/4444" in res.raw_payload
    assert "rlwrap nc -lvnp 4444" in res.listener_command
    assert not res.is_encrypted


def test_reverse_shell_generation_powershell_encoded() -> None:
    req = PayloadRequest(
        lhost="10.10.14.5",
        lport=5555,
        language=ShellLanguage.POWERSHELL,
        platform=ShellPlatform.WINDOWS,
        shell_type=ShellType.REVERSE_TCP,
        encoding=EncodingType.POWERSHELL_BASE64,
        shell_binary="powershell.exe",
    )
    res = ReverseShellGenerator.generate(req)
    assert "-EncodedCommand" in res.encoded_payload
    assert "10.10.14.5" in res.raw_payload


def test_reverse_shell_generation_tls() -> None:
    req = PayloadRequest(
        lhost="10.0.0.1",
        lport=8443,
        language=ShellLanguage.PYTHON,
        platform=ShellPlatform.LINUX,
        shell_type=ShellType.REVERSE_TLS,
        encoding=EncodingType.RAW,
    )
    res = ReverseShellGenerator.generate(req)
    assert res.is_encrypted
    assert "ssl.SSLContext" in res.raw_payload
    assert "ncat --ssl -lvnp 8443" in res.listener_command


def test_reverse_shell_all_languages() -> None:
    for lang in ShellLanguage:
        req = PayloadRequest(
            lhost="172.16.0.2",
            lport=9999,
            language=lang,
            platform=ShellPlatform.LINUX
            if lang != ShellLanguage.POWERSHELL
            else ShellPlatform.WINDOWS,
        )
        res = ReverseShellGenerator.generate(req)
        assert "172.16.0.2" in res.raw_payload
        assert "9999" in res.raw_payload
        assert res.listener_command


def test_evasion_encoder_formats() -> None:
    raw = "cat /etc/passwd"

    # Base64
    b64 = EvasionEncoder.encode(raw, EncodingType.BASE64)
    assert b64 != raw

    # URL & Double URL
    url = EvasionEncoder.encode(raw, EncodingType.URL_ENCODE)
    double_url = EvasionEncoder.encode(raw, EncodingType.DOUBLE_URL_ENCODE)
    assert "%20" in url
    assert "%2520" in double_url

    # Hex
    hex_str = EvasionEncoder.encode(raw, EncodingType.HEX)
    assert "\\x63\\x61\\x74" in hex_str

    # IFS wrap
    ifs_wrapped = EvasionEncoder.wrap_ifs_evasion(raw)
    assert "cat${IFS}/etc/passwd" == ifs_wrapped


def test_builtin_polyglots_catalog() -> None:
    assert len(BUILTIN_POLYGLOTS) >= 6
    categories = {p.category for p in BUILTIN_POLYGLOTS}
    assert PolyglotCategory.XSS in categories
    assert PolyglotCategory.SQLI in categories
    assert PolyglotCategory.CMDI in categories
    assert PolyglotCategory.SSTI in categories
    assert PolyglotCategory.LFI in categories

    for p in BUILTIN_POLYGLOTS:
        assert p.id
        assert p.name
        assert p.payload
        assert len(p.contexts_bypassed) > 0


@pytest.mark.asyncio
async def test_async_shell_listener_lifecycle() -> None:
    manager = ShellListenerManager()
    test_port = 24445

    # 1. Start Listener
    start_res = await manager.start_listener(port=test_port, host="127.0.0.1")
    assert start_res.get("success") is True
    assert len(manager.list_listeners()) == 1

    # 2. Connect Mock Client Shell
    client_reader, client_writer = await asyncio.open_connection("127.0.0.1", test_port)
    await asyncio.sleep(0.1)

    sessions = manager.list_sessions()
    assert len(sessions) >= 1
    session = sessions[0]
    assert session.status == ShellSessionStatus.CONNECTED

    # Mock client loop responding to commands
    async def _mock_shell_worker() -> None:
        try:
            line = await client_reader.readline()
            if line:
                cmd = line.decode().strip()
                if cmd == "whoami":
                    client_writer.write(b"root\n")
                    await client_writer.drain()
        except Exception:
            pass

    worker_task = asyncio.create_task(_mock_shell_worker())

    # 3. Dispatch command from listener
    output = await manager.send_command(session.session_id, "whoami", timeout=1.0)
    assert "root" in output

    await worker_task
    client_writer.close()
    await client_writer.wait_closed()

    # 4. Stop Listener
    stopped = await manager.stop_listener(test_port)
    assert stopped is True
    assert len(manager.list_listeners()) == 0


def test_cli_payload_generate() -> None:
    result = runner.invoke(
        payload_cli_app,
        ["generate", "--language", "python", "--lhost", "10.0.0.5", "--lport", "4444"],
    )
    assert result.exit_code == 0
    assert "10.0.0.5:4444" in result.output
    assert "PYTHON" in result.output


def test_cli_payload_list() -> None:
    result = runner.invoke(payload_cli_app, ["list"])
    assert result.exit_code == 0
    assert "Supported Reverse Shell Languages" in result.output
    assert "bash" in result.output.lower()
    assert "powershell" in result.output.lower()


def test_cli_payload_polyglots() -> None:
    result = runner.invoke(payload_cli_app, ["polyglots", "--category", "xss"])
    assert result.exit_code == 0
    assert "XSS" in result.output
    assert "0xSobky" in result.output
