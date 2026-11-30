"""Desktop console launcher (packaging/desktop): address parsing, certificate pinning, installer."""
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DESKTOP = ROOT / "packaging" / "desktop"
LAUNCHER = DESKTOP / "sentinel-console"

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("openssl") is None or os.name == "nt",
    reason="needs bash and openssl on Linux",
)


def run(script, env=None, **kw):
    full = {**os.environ, "SENTINEL_CONSOLE_SOURCE_ONLY": "1", **(env or {})}
    return subprocess.run(["bash", "-c", f'source "{LAUNCHER}"; {script}'], env=full,
                          capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60, **kw)


@pytest.mark.parametrize("given,expected", [
    ("192.168.1.20", "https://192.168.1.20:9000"),
    ("pi.local", "https://pi.local:9000"),
    ("https://pi.local:9443/dashboard", "https://pi.local:9443"),
    ("http://10.0.0.5", "http://10.0.0.5:9000"),
    ("::1", "https://[::1]:9000"),
    ("[::1]:9000", "https://[::1]:9000"),
])
def test_normalise_url(given, expected):
    out = run(f'normalise_url "{given}"')
    assert out.returncode == 0 and out.stdout == expected


@pytest.mark.parametrize("given", ["ftp://x", "bad host", "a;rm -rf /", ""])
def test_normalise_url_rejects(given):
    assert run(f'normalise_url "{given}"').returncode != 0


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _cert(tmp, name):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", str(tmp / f"{name}.key"), "-out", str(tmp / f"{name}.pem"),
                    "-days", "2", "-subj", "/CN=test"], check=True, capture_output=True)


def _serve(tmp, name, port):
    proc = subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-cert", str(tmp / f"{name}.pem"),
                             "-key", str(tmp / f"{name}.key"), "-www", "-quiet"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return proc
        except OSError:
            time.sleep(0.1)
    proc.kill()
    pytest.skip("openssl s_server did not start")


def test_local_self_signed_is_pinned_and_a_changed_key_is_refused(tmp_path):
    _cert(tmp_path, "a")
    _cert(tmp_path, "b")
    port = _free_port()
    env = {"XDG_CONFIG_HOME": str(tmp_path / "cfg"), "SENTINEL_PORT": str(port)}

    server = _serve(tmp_path, "a", port)
    try:
        out = run("connect localhost", env)
        assert out.returncode == 0, out.stderr
        conf = (tmp_path / "cfg" / "sentineledgeai-console" / "console.conf").read_text()
        expected = subprocess.run(
            f'openssl x509 -in "{tmp_path / "a.pem"}" -pubkey -noout | openssl pkey -pubin -outform der'
            ' | openssl dgst -sha256 -binary | base64', shell=True, capture_output=True, text=True).stdout.strip()
        assert f"URL=https://localhost:{port}" in conf
        assert f"SPKI={expected}" in conf
        assert run("load_conf && check_pin", env).returncode == 0
    finally:
        server.kill()
        server.wait()

    server = _serve(tmp_path, "b", port)
    try:
        assert run("load_conf && check_pin", env).returncode != 0
    finally:
        server.kill()
        server.wait()


def test_remote_self_signed_needs_confirmation(tmp_path):
    _cert(tmp_path, "a")
    port = _free_port()
    env = {"XDG_CONFIG_HOME": str(tmp_path / "cfg"), "SENTINEL_PORT": str(port)}
    server = _serve(tmp_path, "a", port)
    try:
        # pretend the address is remote and nobody can answer the fingerprint question
        out = run("is_loopback() { return 1; }; connect 127.0.0.1", env)
        assert out.returncode != 0
        assert not (tmp_path / "cfg" / "sentineledgeai-console" / "console.conf").exists()
    finally:
        server.kill()
        server.wait()


def test_user_install_and_uninstall(tmp_path):
    env = {**os.environ, "HOME": str(tmp_path), "XDG_DATA_HOME": ""}
    subprocess.run(["bash", str(DESKTOP / "install.sh")], env=env, check=True, capture_output=True)
    desktop = tmp_path / ".local/share/applications/sentineledgeai-console.desktop"
    assert (tmp_path / ".local/bin/sentinel-console").exists()
    assert (tmp_path / ".local/share/icons/hicolor/scalable/apps/sentineledgeai.svg").exists()
    assert f"Exec={tmp_path}/.local/bin/sentinel-console" in desktop.read_text()
    subprocess.run(["bash", str(DESKTOP / "install.sh"), "--uninstall"], env=env, check=True, capture_output=True)
    assert not desktop.exists()
