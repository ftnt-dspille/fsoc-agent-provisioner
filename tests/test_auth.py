"""Login: password hashing, rate limiting, session expiry, saved state."""
import os
import stat

import pytest

import auth
from app_config import Settings, load_settings, read_state, write_state


def test_hash_roundtrip_and_wrong_password():
    stored = auth.hash_password("pw-one-two-three")
    assert stored.startswith("scrypt$")
    assert "pw-one-two-three" not in stored
    assert auth.verify_password("pw-one-two-three", stored)
    assert not auth.verify_password("pw-one-two-four", stored)
    assert not auth.verify_password("", stored)


def test_malformed_hash_never_verifies():
    for bad in ("", "scrypt$x", "md5$1$1$1$AA$AA", "scrypt$16384$8$1$!!$!!"):
        assert not auth.verify_password("anything", bad)


def test_password_length_is_capped():
    stored = auth.hash_password("x")
    assert not auth.verify_password("x" * (auth.MAX_PASSWORD_CHARS + 1), stored)


def test_generated_password_printed_once_and_hash_stored_owner_only(tmp_path, capsys):
    hash_file = tmp_path / "admin.hash"
    stored = auth.resolve_admin_hash("", "", hash_file)
    out = capsys.readouterr().err
    assert "Admin password (shown once): " in out
    password = out.split("Admin password (shown once): ")[1].split("\n")[0].strip()
    assert auth.verify_password(password, stored)
    assert stat.S_IMODE(os.stat(hash_file).st_mode) == 0o600
    assert password not in hash_file.read_text()
    # second start: the stored hash is reused and nothing is printed
    again = auth.resolve_admin_hash("", "", hash_file)
    assert again == stored
    assert "shown once" not in capsys.readouterr().err


def test_configured_password_wins_over_file(tmp_path):
    hash_file = tmp_path / "admin.hash"
    hash_file.write_text(auth.hash_password("from-file"))
    stored = auth.resolve_admin_hash("from-env", "", hash_file)
    assert auth.verify_password("from-env", stored)


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def test_login_limiter_locks_then_releases():
    clock = Clock()
    lim = auth.LoginLimiter(max_failures=3, window_s=60, lockout_s=120, clock=clock)
    for _ in range(3):
        assert lim.retry_after("1.2.3.4") == 0
        lim.record_failure("1.2.3.4")
    assert lim.retry_after("1.2.3.4") == pytest.approx(120)
    assert lim.retry_after("5.6.7.8") == 0  # other clients unaffected
    clock.t += 121
    assert lim.retry_after("1.2.3.4") == 0


def test_login_limiter_failures_outside_window_do_not_count():
    clock = Clock()
    lim = auth.LoginLimiter(max_failures=3, window_s=60, lockout_s=120, clock=clock)
    lim.record_failure("k")
    lim.record_failure("k")
    clock.t += 61
    lim.record_failure("k")
    assert lim.retry_after("k") == 0


def test_session_expires_and_is_stored_as_digest():
    clock = Clock(0.0)
    store = auth.SessionStore(ttl_s=100, clock=clock)
    token = store.create()
    assert store.valid(token)
    assert token not in repr(store._expiry)          # only a digest is kept
    clock.t = 99.9
    assert store.valid(token)
    clock.t = 100.0
    assert not store.valid(token)
    assert len(store) == 0


def test_session_revoke_and_unknown_tokens():
    store = auth.SessionStore(ttl_s=100)
    token = store.create()
    store.revoke(token)
    assert not store.valid(token)
    assert not store.valid(None)
    assert not store.valid("guess")


def test_state_file_is_owner_only_and_refuses_line_breaks(tmp_path):
    s = Settings(data_dir=tmp_path)
    write_state(s, {"FSOC_HOST": "fsoc.example.com", "FSOC_API_KEY": "k1"})
    assert stat.S_IMODE(os.stat(s.state_file).st_mode) == 0o600
    write_state(s, {"AGENT_NAME": "agent-a"})
    assert read_state(s) == {"FSOC_HOST": "fsoc.example.com", "FSOC_API_KEY": "k1",
                             "AGENT_NAME": "agent-a"}
    with pytest.raises(ValueError):
        write_state(s, {"FSOC_HOST": "x\nFSOC_API_KEY=evil"})


def test_load_settings_rejects_unknown_mode():
    with pytest.raises(ValueError):
        load_settings({"PROVISIONER_MODE": "ssh-everything"})
    assert load_settings({"PROVISIONER_MODE": "local"}).mode == "local"
