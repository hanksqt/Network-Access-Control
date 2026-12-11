"""PKI tests (PROJECT_SPEC.md phase 4): real TLS 1.2 handshakes against a freshly built lab PKI.

The server side checks the client the way FreeRADIUS does: the NAC Lab CA only, a client
certificate required, the `sslclient` purpose (OpenSSL's default for a TLS server), and the CRL.
"""

import os
import pathlib
import ssl
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    out = tmp_path_factory.mktemp("pki") / "out"
    stage = out.parent / "build"
    env = {**os.environ, "PKI_OUT": str(out), "BUILD_DIR": str(stage)}
    subprocess.run(["bash", str(ROOT / "scripts/build_pki.sh")], env=env, check=True, capture_output=True)
    subprocess.run(["bash", str(ROOT / "scripts/stage_pki.sh")], env=env, check=True, capture_output=True)
    return out


def _server_ctx(pki, crl=True, cert="radius.nac.test"):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(pki / "certs" / f"{cert}.crt", pki / "private" / f"{cert}.key")
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(pki / "nac-ca.crt")
    if crl:
        ctx.load_verify_locations(pki / "nac-ca.crl.pem")
        ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    return ctx


def _client_ctx(pki, cn, check_hostname=True):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(pki / "nac-ca.crt")
    ctx.check_hostname = check_hostname
    if cn:
        ctx.load_cert_chain(pki / "certs" / f"{cn}.crt", pki / "private" / f"{cn}.key")
    return ctx


def handshake(server_ctx, client_ctx, server_hostname="radius.nac.test"):
    """Run a TLS handshake over memory BIOs. Returns (server error, client error), None on success."""
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname=server_hostname)
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    errors = {"client": None, "server": None}
    done = {"client": False, "server": False}
    for _ in range(20):
        for name, end in (("client", client), ("server", server)):
            if done[name]:
                continue
            try:
                end.do_handshake()
                done[name] = True
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError as exc:
                errors[name], done[name] = exc, True
            s_in.write(c_out.read())
            c_in.write(s_out.read())
        if all(done.values()):
            break
    return errors["server"], errors["client"]


# 1. laptop1 is accepted.
def test_good_device_accepted(pki):
    server_err, client_err = handshake(_server_ctx(pki), _client_ctx(pki, "laptop1.corp.nac.test"))
    assert server_err is None and client_err is None


def test_iot_device_accepted(pki):
    server_err, _ = handshake(_server_ctx(pki), _client_ctx(pki, "cam1.iot.nac.test"))
    assert server_err is None


# 2. Every bad certificate is refused, with the OpenSSL reason FreeRADIUS logs (W13, appendix C).
@pytest.mark.parametrize(
    ("cn", "reason"),
    [
        ("laptop2.corp.nac.test", "certificate revoked"),
        ("laptop3.corp.nac.test", "certificate has expired"),
        ("laptop4.corp.nac.test", "unsuitable certificate purpose"),
        ("rogue.corp.nac.test", "unable to get local issuer certificate"),
    ],
)
def test_bad_devices_refused(pki, cn, reason):
    server_err, client_err = handshake(_server_ctx(pki), _client_ctx(pki, cn))
    assert server_err is not None, f"{cn} was accepted"
    assert reason in str(server_err)
    assert client_err is not None


def test_no_client_certificate_refused(pki):
    server_err, _ = handshake(_server_ctx(pki), _client_ctx(pki, None))
    assert server_err is not None


# 3. Without the CRL check, the revoked laptop2 gets in: the CRL is what refuses it.
def test_crl_is_what_refuses_laptop2(pki):
    server_err, client_err = handshake(_server_ctx(pki, crl=False), _client_ctx(pki, "laptop2.corp.nac.test"))
    assert server_err is None and client_err is None


# 4. The supplicant side (W21): a client checking the server refuses a wrong name or a wrong EKU.
def test_client_refuses_wrong_server_name(pki):
    _, client_err = handshake(_server_ctx(pki), _client_ctx(pki, "laptop1.corp.nac.test"), "evil.nac.test")
    assert client_err is not None
    assert "Hostname mismatch" in str(client_err)


def test_client_refuses_server_cert_without_server_eku(pki):
    # laptop1 has clientAuth only. The name check is off so only the purpose can fail.
    server = _server_ctx(pki, cert="laptop1.corp.nac.test")
    _, client_err = handshake(server, _client_ctx(pki, "laptop1.corp.nac.test", check_hostname=False))
    assert client_err is not None
    assert "unsuitable certificate purpose" in str(client_err)


def test_server_cert_profile(pki):
    text = subprocess.run(["openssl", "x509", "-noout", "-text", "-in", pki / "certs/radius.nac.test.crt"],
                          capture_output=True, text=True, check=True).stdout
    assert "DNS:radius.nac.test" in text
    assert "TLS Web Server Authentication" in text
    # -nameopt RFC2253 prints the same on OpenSSL 3.0 (noble, the CI runner) and 3.5 ("CN = x" vs "CN=x").
    issuer = subprocess.run(["openssl", "x509", "-noout", "-issuer", "-nameopt", "RFC2253", "-in",
                             pki / "certs/radius.nac.test.crt"], capture_output=True, text=True, check=True).stdout
    assert issuer.strip() == "issuer=CN=NAC Lab CA"


def test_ca_dates(pki):
    out = subprocess.run(["openssl", "x509", "-noout", "-startdate", "-enddate", "-in", pki / "nac-ca.crt"],
                         capture_output=True, text=True, check=True).stdout
    assert "notBefore=Jan  1 00:00:00 2025 GMT" in out
    assert "notAfter=Jan  1 00:00:00 2035 GMT" in out


def test_keys_are_private(pki):
    for key in (pki / "private").glob("*.key"):
        assert key.stat().st_mode & 0o777 == 0o600, key


# Staging (2.12.2): each node gets only what it needs (2.10 item 7).
def _names(path):
    return sorted(p.name for p in path.iterdir())


def test_staging_least_privilege(pki):
    stage = pki.parent / "build" / "pki"
    assert _names(stage / "radius") == ["nac-ca.crl.pem", "nac-ca.crt", "radius.nac.test.crt", "radius.nac.test.key"]
    assert _names(stage / "hosts/h1") == ["laptop1.corp.nac.test.crt", "laptop1.corp.nac.test.key", "nac-ca.crt"]
    assert _names(stage / "hosts/h2") == ["nac-ca.crt"]
    assert _names(stage / "hosts/h3") == [] and _names(stage / "hosts/h4") == []
    h5 = {"laptop2", "laptop3", "laptop4", "laptop5"}
    assert _names(stage / "hosts/h5") == sorted(
        ["nac-ca.crt"] + [f"{n}.corp.nac.test.{e}" for n in h5 | {"rogue"} for e in ("crt", "key")]
        + [f"cam1.iot.nac.test.{e}" for e in ("crt", "key")]
    )
    tester = {"laptop1", "laptop2", "laptop3", "laptop4", "rogue"}
    assert _names(stage / "tester") == sorted(["nac-ca.crt"] + [f"{n}.corp.nac.test.{e}" for n in tester
                                                                for e in ("crt", "key")])
    for key in stage.rglob("*.key"):
        assert key.stat().st_mode & 0o077 == 0, key
