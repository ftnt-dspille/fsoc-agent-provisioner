"""AgentVM.run must not put the sudo password in front of input_data.

sudo reads a password from stdin only when it asks for one. As root, or with
passwordless sudo, it doesn't ask, so a password line written to stdin became
part of the payload (it corrupted the agent's keys and db_config)."""
import provision_agent as pa


class FakeChannel:
    def __init__(self, rc=0):
        self.rc = rc

    def recv_exit_status(self):
        return self.rc

    def shutdown_write(self):
        pass


class FakeStream:
    def __init__(self, rc=0, data=b""):
        self.channel = FakeChannel(rc)
        self.data = data
        self.written = b""

    def write(self, b):
        self.written += b.encode() if isinstance(b, str) else b

    def flush(self):
        pass

    def read(self):
        return self.data


class FakeClient:
    def __init__(self, sudo_needs_pass):
        self.sudo_needs_pass = sudo_needs_pass
        self.commands = []
        self.stdins = []

    def exec_command(self, cmd, timeout=None):
        self.commands.append(cmd)
        rc = 1 if (cmd == "sudo -n true" and self.sudo_needs_pass) else 0
        stdin = FakeStream()
        self.stdins.append(stdin)
        return stdin, FakeStream(rc), FakeStream()


def run(user, sudo_needs_pass):
    vm = pa.AgentVM(host="vm.example.com", ssh_user=user, ssh_pass="the-ssh-password")
    vm._client = FakeClient(sudo_needs_pass)
    vm.run("base64 -d > /tmp/x", sudo=True, input_data=b"UEFZTE9BRA==\n")
    return vm._client


def test_root_gets_payload_only_and_no_sudo():
    c = run("root", sudo_needs_pass=False)
    assert c.commands == ["base64 -d > /tmp/x"]
    assert c.stdins[-1].written == b"UEFZTE9BRA==\n"


def test_passwordless_sudo_gets_payload_only():
    c = run("admin", sudo_needs_pass=False)
    assert c.commands[-1].startswith("sudo -n ")
    assert c.stdins[-1].written == b"UEFZTE9BRA==\n"


def test_password_sudo_gets_password_then_payload():
    c = run("admin", sudo_needs_pass=True)
    assert c.commands[-1].startswith("sudo -S ")
    assert c.stdins[-1].written == b"the-ssh-password\nUEFZTE9BRA==\n"
