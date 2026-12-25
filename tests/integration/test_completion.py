import os
import pty
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest


@pytest.mark.integration
def test_installed_pm_completes_ge_to_generate_and_get(tmp_path):
    result = subprocess.run(
        [Path(sys.executable).with_name("pm")],
        capture_output=True, text=True,
        env={
            **os.environ,
            "PM_DATA_DIR": str(tmp_path / "pm"),
            "_ARGCOMPLETE": "1",
            "_ARGCOMPLETE_IFS": "\n",
            "_ARGCOMPLETE_STDOUT_FILENAME": str(tmp_path / "completions"),
            "COMP_LINE": "pm ge",
            "COMP_POINT": "5",
        },
    )
    assert (result.returncode, (tmp_path / "completions").read_text().split("\n")) == (0, ["generate", "get"])


def read_until_quiet(fd, deadline):
    output = b""
    while time.monotonic() < deadline and select.select([fd], [], [], 0.5)[0]:
        try:
            output += os.read(fd, 4096)
        except OSError:
            break
    return output.decode(errors="replace")


# Start an interactive bash in a pseudo-terminal, load `pm completion`, type `line`, press Tab twice,
# and return everything bash printed in response to the two Tabs
def press_tab_twice_in_bash(line, workdir, env):
    script = workdir / "pm-completion.bash"
    script.write_text(subprocess.run([Path(sys.executable).with_name("pm"), "completion"], env=env,
                                     capture_output=True, text=True, check=True).stdout)
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(workdir)
        os.execvpe("bash", ["bash", "--norc", "--noprofile", "-i"], {**env, "PS1": "$ ", "TERM": "dumb"})
    deadline = time.monotonic() + 10
    read_until_quiet(fd, deadline)
    os.write(fd, f"source {script}\n".encode())
    read_until_quiet(fd, deadline)
    os.write(fd, line.encode() + b"\t\t")
    shown = read_until_quiet(fd, deadline)
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    os.close(fd)
    return shown


@pytest.mark.integration
def test_tab_after_pm_generate_in_real_bash_offers_no_file_names(tmp_path):
    (tmp_path / "SOMEFILE.txt").touch()
    env = {**os.environ, "PM_DATA_DIR": str(tmp_path / "pm"),
           "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"}

    assert "SOMEFILE.txt" not in press_tab_twice_in_bash("pm generate ", tmp_path, env)


# The path of pm export-kdbx is an argument where files are what the user wants: Tab offers the previous export to
# replace and the directories on the way to another place. Checked in a real bash, since the names come from the shell.
@pytest.mark.integration
def test_tab_after_pm_export_kdbx_in_real_bash_offers_file_and_directory_names(tmp_path):
    (tmp_path / "alice.kdbx").touch()
    (tmp_path / "Documents").mkdir()
    env = {**os.environ, "PM_DATA_DIR": str(tmp_path / "pm"),
           "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"}

    shown = press_tab_twice_in_bash("pm export-kdbx ", tmp_path, env)

    assert "alice.kdbx" in shown
    assert "Documents/" in shown


# The whole path in real processes: the installed pm registers and logs in alice (a real session agent, on a short
# socket path of its own), saves github and gitlab and converts them with pm encrypt-labels, so vault.json holds
# neither label in plain text. Tab in a real bash then lists both, decrypted through the agent (after "git", their
# common prefix, so bash lists them on the second Tab instead of inserting it on the first). Logout sends LOCK at
# the end, whatever happens. The passwords are test placeholders.
@pytest.mark.integration
def test_tab_in_real_bash_completes_a_format_2_label_while_logged_in(tmp_path):
    socket_dir = tempfile.mkdtemp(prefix="pm-")
    env = {**os.environ, "PM_DATA_DIR": str(tmp_path / "pm"), "PM_AGENT_SOCKET": os.path.join(socket_dir, "agent.sock"),
           "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"}
    env.pop("PM_STORAGE", None)

    def pm(*args, answer=""):
        return subprocess.run(["pm", *args], env=env, input=answer, capture_output=True, text=True, check=True)

    try:
        pm("register", "--username", "alice", "--password", "alice_wonderland")
        pm("login", "--username", "alice", "--password", "alice_wonderland")
        pm("set", "github", "--password", "test-only-pass-1")
        pm("set", "gitlab", "--password", "test-only-pass-2")
        pm("encrypt-labels", answer="y\n")
        vault = (tmp_path / "pm" / "vault.json").read_text()

        shown = press_tab_twice_in_bash("pm get git", tmp_path, env)
    finally:
        pm("logout")
        shutil.rmtree(socket_dir, ignore_errors=True)

    assert "github" not in vault and "gitlab" not in vault
    assert "github" in shown
    assert "gitlab" in shown
