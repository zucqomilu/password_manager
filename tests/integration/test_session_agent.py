import os
import re
import threading
import time
from unittest.mock import patch

import pytest

from password_manager.agent import create_listener, run_agent, send_request
from password_manager.cli import main
from password_manager.memory import lock_buffer


# Files and agent socket in a throwaway dir, with a real agent daemon instead of the fake one set_test_env gives.
# Whatever the test does, the agent is sent LOCK at the end, so no daemon outlives it.
@pytest.fixture
def real_agent_socket(tmp_path, monkeypatch):
    socket_path = str(tmp_path / "run" / "agent.sock")
    monkeypatch.setenv("VAULT_FILE", str(tmp_path / "vault.json"))
    monkeypatch.setenv("USERS_FILE", str(tmp_path / "users.json"))
    monkeypatch.setenv("PM_AGENT_SOCKET", socket_path)
    yield socket_path
    send_request(socket_path, {"cmd": "LOCK"})


# The agent removes its socket on its way out, just after it has answered the LOCK
def wait_for_removal(path, timeout=2):
    deadline = time.monotonic() + timeout
    while os.path.exists(path) and time.monotonic() < deadline:
        time.sleep(0.01)
    return not os.path.exists(path)


@pytest.mark.integration
def test_login_starts_the_agent_set_and_get_work_logout_stops_it(real_agent_socket, capsys, tmp_path):
    main(["register", "--username", "alice", "--password", "correct horse battery"])
    main(["login", "--username", "alice", "--password", "correct horse battery"])
    assert send_request(real_agent_socket, {"cmd": "STATUS"})["username"] == "alice"

    main(["set", "github", "--password", "supersecurepass1"])
    with patch("password_manager.core.pyperclip.copy"):
        main(["get", "github", "--show"])
    assert "Password: supersecurepass1" in capsys.readouterr().out
    # Encrypted by the agent: the vault on disk never holds the plaintext
    assert "supersecurepass1" not in (tmp_path / "vault.json").read_text()

    main(["logout"])
    assert capsys.readouterr().out == "Session cleared.\n"
    assert wait_for_removal(real_agent_socket)
    assert send_request(real_agent_socket, {"cmd": "STATUS"}) is None


# The agent runs in a thread here, not as a daemon, so test_clock's frozen time.time() is the clock it checks the TTL
# against: the full 15 minutes pass in an instant, with no sleep and no shortened TTL.
@pytest.mark.integration
def test_the_agent_expires_after_the_ttl_and_get_asks_for_login(real_agent_socket, test_clock, capsys):
    agent_thread = threading.Thread(target=run_agent, args=(create_listener(real_agent_socket),), daemon=True)
    agent_thread.start()
    main(["register", "--username", "alice", "--password", "correct horse battery"])
    main(["login", "--username", "alice", "--password", "correct horse battery"])
    main(["set", "github", "--password", "supersecurepass1"])
    capsys.readouterr()

    test_clock[0] += 15 * 60
    with patch("password_manager.core.pyperclip.copy") as mock_copy:
        main(["get", "github", "--show"])

    assert capsys.readouterr().out == "You are not logged in. Please run `login` first.\n"
    mock_copy.assert_not_called()
    # The login reused this agent instead of spawning a daemon, so the thread is what held the key
    send_request(real_agent_socket, {"cmd": "LOCK"})
    agent_thread.join(timeout=2)
    assert not agent_thread.is_alive()


# Nothing arrives after the login, so only the agent's own accept timeout can end it. A thread again, with the TTL
# patched down to a second; the register runs first, so the locked agent's wait for UNLOCK is not part of the test.
@pytest.mark.integration
def test_an_idle_agent_exits_after_the_ttl_without_receiving_any_request(real_agent_socket, monkeypatch, capsys):
    monkeypatch.setattr("password_manager.agent.SESSION_TTL", 1.0)
    main(["register", "--username", "alice", "--password", "correct horse battery"])
    agent_thread = threading.Thread(target=run_agent, args=(create_listener(real_agent_socket),), daemon=True)
    agent_thread.start()
    main(["login", "--username", "alice", "--password", "correct horse battery"])
    capsys.readouterr()
    assert agent_thread.is_alive()

    agent_thread.join(timeout=3)

    # Gone on its own: the key has left memory and the socket is removed, with no LOCK and no request at all
    assert not agent_thread.is_alive()
    assert not os.path.exists(real_agent_socket)
    main(["get", "github"])
    assert capsys.readouterr().out == "You are not logged in. Please run `login` first.\n"


# The agent runs in a thread so the test can reach its key buffer at all: the real daemon is non-dumpable, so no
# other process can read its memory, which is the hardening this feature adds. The buffer is caught on its way
# through the real lock_buffer(); everything else is real: socket, mlock, encryption, LOCK and the wipe.
# Only the agent's own buffer can be checked: the copies inside Python and cryptography are out of reach.
@pytest.mark.integration
def test_after_lock_the_agents_key_buffer_is_all_zeros(real_agent_socket, monkeypatch, capsys):
    held_buffers = []
    monkeypatch.setattr("password_manager.agent.lock_buffer", lambda buffer: held_buffers.append(buffer) or lock_buffer(buffer))
    main(["register", "--username", "alice", "--password", "correct horse battery"])
    agent_thread = threading.Thread(target=run_agent, args=(create_listener(real_agent_socket),), daemon=True)
    agent_thread.start()
    main(["login", "--username", "alice", "--password", "correct horse battery"])
    main(["set", "github", "--password", "supersecurepass1"])
    (key_buffer,) = held_buffers
    # A real key, in use: set encrypted with it
    assert key_buffer != bytearray(len(key_buffer))

    main(["logout"])
    agent_thread.join(timeout=2)

    assert not agent_thread.is_alive()
    assert key_buffer == bytearray(44)


# Real main(), real socket code, no fake agent: the only way to see that no agent is started is that nothing was
# created on disk. start_agent() makes the socket dir before it spawns the daemon, so a missing dir means no daemon.
@pytest.mark.integration
def test_login_with_a_too_long_pm_agent_socket_prints_the_reason_and_starts_no_agent(real_agent_socket, monkeypatch, capsys, tmp_path):
    long_socket_path = tmp_path / ("x" * 80) / "agent.sock"
    assert len(os.fsencode(long_socket_path)) > 107
    main(["register", "--username", "alice", "--password", "correct horse battery"])
    monkeypatch.setenv("PM_AGENT_SOCKET", str(long_socket_path))
    capsys.readouterr()

    main(["login", "--username", "alice", "--password", "correct horse battery"])

    assert re.fullmatch(
        r"Login failed: the session agent socket path is too long \(\d+ bytes, at most 107\); set a shorter PM_AGENT_SOCKET\n",
        capsys.readouterr().out,
    )
    assert not long_socket_path.parent.exists()


# Real main(), real socket code: PM_AGENT_SOCKET straight in /tmp, which is root's. create_listener()'s chmod of the
# socket's dir to 0700 is refused, the agent never listens there, and login says which dir and what to set. Nothing
# changes: /tmp keeps its mode, no socket appears, users.json is as it was, and no agent answers at that path.
# Run as root the chmod would succeed and make /tmp private, so the test refuses to run as root.
@pytest.mark.integration
def test_login_with_pm_agent_socket_directly_in_tmp_names_the_directory_and_changes_nothing(real_agent_socket, monkeypatch, capsys, tmp_path):
    assert os.geteuid() != 0, "as root this test would chmod /tmp to 0700"
    socket_path = f"/tmp/pm-test-{tmp_path.name}.sock"
    main(["register", "--username", "alice", "--password", "correct horse battery"])
    users_file, tmp_mode = (tmp_path / "users.json").read_bytes(), os.stat("/tmp").st_mode
    monkeypatch.setenv("PM_AGENT_SOCKET", socket_path)
    capsys.readouterr()

    main(["login", "--username", "alice", "--password", "correct horse battery"])

    assert capsys.readouterr().out == (
        "Login failed: the session agent's directory /tmp could not be made private; "
        "set PM_AGENT_SOCKET to a path inside a directory you own\n"
    )
    assert os.stat("/tmp").st_mode == tmp_mode
    assert not os.path.exists(socket_path)
    assert (tmp_path / "users.json").read_bytes() == users_file
    assert send_request(socket_path, {"cmd": "STATUS"}) is None
