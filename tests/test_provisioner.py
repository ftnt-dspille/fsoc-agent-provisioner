"""Provisioner rules: version guards, hostname validation, quoting, redaction, TLS."""
import logging
import os
import shlex
import ssl
import stat

import pytest

import provision_agent as pa


def test_require_concrete_versions_refuses_latest():
    with pytest.raises(pa.ConfigError):
        pa.require_concrete_versions([{"name": "fortigate-firewall", "version": "latest"}], "t")
    with pytest.raises(pa.ConfigError):
        pa.require_concrete_versions([{"name": "x", "version": ""}], "t")
    ok = [{"name": "fortigate-firewall", "version": "1.2.3"},
          {"name": pa.BRIDGE_CONNECTOR, "version": "latest"}]  # bridge is passed through
    assert pa.require_concrete_versions(ok, "t") == ok


def test_newest_first_is_numeric_and_drops_non_numbers():
    assert pa.newest_first(["3.7.1", "latest", "10.0", "3.10", "bogus", None, "3.9"]) == \
        ["10.0", "3.10", "3.9", "3.7.1"]
    assert pa.newest_first([]) == []


@pytest.mark.parametrize("good", ["fsoc.example.com", "203.0.113.10", "a-b.c.example.com", "fd00::1"])
def test_validate_hostname_accepts(good):
    assert pa.validate_hostname(good, "h") == good


@pytest.mark.parametrize("bad", ["", "a;rm -rf /", "x y", "$(id)", "host\n192.0.2.10 evil", "-bad",
                                 "a" * 300, "bad_host!"])
def test_validate_hostname_refuses(bad):
    with pytest.raises(pa.ConfigError):
        pa.validate_hostname(bad, "h")


def test_sme_hosts_command_quotes_the_name():
    cmd = pa.sme_hosts_command("soar.example.com", "fsoc.example.com")
    assert "\"$ip \"'soar.example.com'" in cmd          # quoted, never bare in the root shell
    assert "echo \"$ip soar.example.com\"" not in cmd


def test_sh_quote_round_trips_hostile_input():
    evil = "a'b\"c$(id)`x`;y"
    assert shlex.split("echo " + pa._sh_quote(evil)) == ["echo", evil]


def test_redact_text_masks_keys_and_flags():
    text = ("request Authorization: API-KEY abc123SECRET ; "
            "cmd --fsoc-api-key LEAKME --fsoc-pass hunter22 PGPASSWORD=pgsecret "
            "password: plainpw token=tok987")
    out = pa.redact_text(text, secrets=("abc123SECRET",))
    for leaked in ("abc123SECRET", "LEAKME", "hunter22", "pgsecret", "plainpw", "tok987"):
        assert leaked not in out
    assert "<REDACTED>" in out


def test_redact_filter_applies_to_log_records(capsys):
    records = []

    class Capture(logging.Handler):
        def emit(self, record):
            records.append(record.getMessage())

    handler = Capture()
    flt = pa._RedactFilter()
    level = pa.log.level
    pa.log.setLevel(logging.DEBUG)
    pa.log.addFilter(flt)
    pa.log.addHandler(handler)
    try:
        pa.log.info("ssh$ echo --fsoc-api-key TOPSECRETKEY and API-KEY ZZZ123")
    finally:
        pa.log.removeHandler(handler)
        pa.log.removeFilter(flt)
        pa.log.setLevel(level)
    assert records and "TOPSECRETKEY" not in records[0] and "ZZZ123" not in records[0]


def test_log_file_is_created_owner_only(tmp_path):
    logfile = tmp_path / "run.log"
    before = list(pa.log.handlers)
    try:
        pa.setup_logging(logfile, verbose=False)
    finally:
        for h in list(pa.log.handlers):
            if h not in before:
                pa.log.removeHandler(h)
                h.close()
    assert stat.S_IMODE(os.stat(logfile).st_mode) == 0o600


def test_read_secret_file_refuses_group_or_world_readable(tmp_path, monkeypatch):
    f = tmp_path / "key"
    f.write_text("s3cret\n")
    os.chmod(f, 0o644)
    with pytest.raises(pa.ConfigError):
        pa.read_secret_file(str(f), "API key")
    os.chmod(f, 0o600)
    assert pa.read_secret_file(str(f), "API key") == "s3cret"


def test_tls_verifies_by_default_and_insecure_is_explicit(monkeypatch):
    monkeypatch.delenv("FSOC_INSECURE", raising=False)
    ctx = pa.ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert pa.curl_tls_flag() == ""
    monkeypatch.setenv("FSOC_INSECURE", "1")
    ctx = pa.ssl_context()
    assert ctx.verify_mode == ssl.CERT_NONE
    assert pa.curl_tls_flag() == "-k "


def test_hub_host_must_look_like_a_host_port():
    assert pa.HOST_PORT_RE.match("fsoc.example.com:8443")
    assert not pa.HOST_PORT_RE.match("https://fsoc.example.com/x")
    assert not pa.HOST_PORT_RE.match("fsoc.example.com --evil")


def test_agent_name_rules():
    assert pa.validate_agent_name("student-01.agent_a")
    for bad in ("", "-lead", "has space", "x" * 65, "a/b"):
        with pytest.raises(pa.ConfigError):
            pa.validate_agent_name(bad)


def test_secret_flags_warning_is_printed(monkeypatch, capsys):
    # main() warns about secrets on argv before anything else; the run is stopped
    # early because no FortiSOC host is given.
    monkeypatch.delenv("FSOC_API_KEY", raising=False)
    with pytest.raises(SystemExit):
        pa.main(["--fsoc-api-key", "ARGVSECRET", "--action", "status"])
    assert "secret passed on the command line" in capsys.readouterr().err
