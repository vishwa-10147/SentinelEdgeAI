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
    # the sensor listens on IPv4 only; 'localhost' could reach a squatter on ::1
    ("localhost", "https://127.0.0.1:9000"),
    ("http://localhost:9443", "http://127.0.0.1:9443"),
])
def test_normalise_url(given, expected):
    out = run(f'normalise_url "{given}"')
    assert out.returncode == 0 and out.stdout == expected


@pytest.mark.parametrize("given", ["ftp://x", "bad host", "a;rm -rf /", ""])
def test_normalise_url_rejects(given):
    assert run(f'normalise_url "{given}"').returncode != 0


@pytest.mark.parametrize("host,loopback", [
    ("127.0.0.1", True), ("127.1.2.3", True), ("::1", True),
    ("127.evil.example", False), ("192.168.1.20", False), ("pi.local", False),
])
def test_is_loopback(host, loopback):
    url = f"https://[{host}]:9000" if ":" in host else f"https://{host}:9000"
    assert (run(f'is_loopback "{url}"').returncode == 0) is loopback


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _cert(tmp, name):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", str(tmp / f"{name}.key"), "-out", str(tmp / f"{name}.pem"),
                    "-days", "2", "-subj", "/CN=test"], check=True, capture_output=True)


def _spki(pem):
    return subprocess.run(
        f'openssl x509 -in "{pem}" -pubkey -noout | openssl pkey -pubin -outform der'
        ' | openssl dgst -sha256 -binary | base64', shell=True, capture_output=True, text=True).stdout.strip()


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


def _env(tmp, port, local_cert):
    return {"XDG_CONFIG_HOME": str(tmp / "cfg"), "SENTINEL_PORT": str(port),
            "SENTINEL_CONSOLE_LOCAL_CERT": str(local_cert)}


def _conf(tmp):
    return tmp / "cfg" / "sentineledgeai-console" / "console.conf"


def test_local_sensor_is_pinned_and_a_changed_key_is_refused(tmp_path):
    _cert(tmp_path, "a")
    _cert(tmp_path, "b")
    port = _free_port()
    env = _env(tmp_path, port, tmp_path / "a.pem")   # sentinelctl published cert a

    server = _serve(tmp_path, "a", port)
    try:
        out = run("first_run", env)
        assert out.returncode == 0, out.stderr
        conf = _conf(tmp_path).read_text()
        assert f"URL=https://127.0.0.1:{port}" in conf
        assert f"SPKI={_spki(tmp_path / 'a.pem')}" in conf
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


def test_local_impostor_is_refused(tmp_path):
    # another program answers on the port with its own self-signed certificate
    _cert(tmp_path, "sensor")
    _cert(tmp_path, "impostor")
    port = _free_port()
    env = _env(tmp_path, port, tmp_path / "sensor.pem")
    server = _serve(tmp_path, "impostor", port)
    try:
        out = run("first_run", env)
        assert out.returncode != 0
        assert not _conf(tmp_path).exists()
    finally:
        server.kill()
        server.wait()


def test_local_without_published_cert_needs_confirmation(tmp_path):
    # no published certificate (older sensor, or none here): ask, never trust silently
    _cert(tmp_path, "a")
    port = _free_port()
    env = _env(tmp_path, port, tmp_path / "missing.pem")
    server = _serve(tmp_path, "a", port)
    try:
        assert run("first_run", env).returncode != 0   # nobody can answer the question
        assert not _conf(tmp_path).exists()
    finally:
        server.kill()
        server.wait()


def test_key_saved_by_v2_19_0_from_an_impostor_is_refused(tmp_path):
    # v2.19.0 saved https://localhost:PORT and whatever key answered there
    _cert(tmp_path, "sensor")
    _cert(tmp_path, "impostor")
    port = _free_port()
    env = _env(tmp_path, port, tmp_path / "sensor.pem")
    _conf(tmp_path).parent.mkdir(parents=True)
    _conf(tmp_path).write_text(f"URL=https://localhost:{port}\nSPKI={_spki(tmp_path / 'impostor.pem')}\n")
    server = _serve(tmp_path, "impostor", port)
    try:
        out = run('load_conf && echo "$URL" && check_pin', env)
        assert f"https://127.0.0.1:{port}" in out.stdout
        assert out.returncode != 0
    finally:
        server.kill()
        server.wait()


def test_remote_self_signed_needs_confirmation(tmp_path):
    _cert(tmp_path, "a")
    port = _free_port()
    env = _env(tmp_path, port, tmp_path / "a.pem")
    server = _serve(tmp_path, "a", port)
    try:
        # pretend the address is remote and nobody can answer the fingerprint question
        out = run("is_loopback() { return 1; }; connect 127.0.0.1", env)
        assert out.returncode != 0
        assert not _conf(tmp_path).exists()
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
