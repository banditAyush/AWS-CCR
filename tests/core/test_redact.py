from __future__ import annotations

from awsccr.core.redact import MASK, scan_mapping, scan_text, scrub_text

SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # pragma: allowlist secret
ACCESS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def assert_no_secret(text: str, *secrets: str) -> None:
    for s in secrets:
        assert s not in text


def test_user_data_findings_are_masked() -> None:
    user_data = "\n".join(
        [
            "#!/bin/bash",
            f"export AWS_ACCESS_KEY_ID={ACCESS_KEY}",
            f"export AWS_SECRET_ACCESS_KEY={SECRET_KEY}",
            "DB_PASSWORD='Sup3rS3cret!'",  # pragma: allowlist secret
            "mysql -u admin -pHunter2Hunter2 db",
            "curl https://admin:p4ssw0rd@example.com/x",  # pragma: allowlist secret
            "echo hello",
        ]
    )
    findings = scan_text(user_data, "userData")
    types = {(f.finding_type, f.location) for f in findings}
    assert ("AWS access key ID", "userData line 2") in types
    assert any(loc == "userData line 3" for _, loc in types)
    assert any(loc == "userData line 4" for _, loc in types)
    assert any(loc == "userData line 5" for _, loc in types)
    assert any(t == "Credentials in URL" for t, _ in types)
    assert not any(loc == "userData line 7" for _, loc in types)
    joined = " ".join(f.preview for f in findings)
    assert_no_secret(joined, SECRET_KEY, ACCESS_KEY, "Sup3rS3cret!", "Hunter2Hunter2", "p4ssw0rd")
    assert MASK in joined
    assert "AKIA" + MASK in joined  # type prefix kept


def test_private_key_block() -> None:
    body = "MIIEowIBAAKCAQEAexamplekeymaterial"
    kind = "RSA PRIVATE" + " KEY"
    begin, end = f"-----BEGIN {kind}-----", f"-----END {kind}-----"
    text = f"{begin}\n{body}\n{end}"
    findings = scan_text(text)
    assert findings[0].finding_type == "Private key"
    assert body not in scrub_text(text)


def test_tokens() -> None:
    gh = "ghp_" + "a" * 36
    jwt = (
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."  # pragma: allowlist secret
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"  # pragma: allowlist secret
    )
    out = scrub_text(f"token {gh} and {jwt}")
    assert_no_secret(out, gh, jwt)


def test_mapping_masks_values_and_keeps_keys() -> None:
    env = {
        "DB_PASSWORD": "abc12345",  # pragma: allowlist secret
        "LOG_LEVEL": "debug",
        "CONFIG": f"key={ACCESS_KEY}",
    }
    findings = scan_mapping(env, "env")
    locs = {f.location: f for f in findings}
    assert set(locs) == {"env key DB_PASSWORD", "env key CONFIG"}
    joined = " ".join(f.preview for f in findings)
    assert_no_secret(joined, "abc12345", ACCESS_KEY)
    assert locs["env key DB_PASSWORD"].preview == f"DB_PASSWORD={MASK}"


def test_clean_text_has_no_findings() -> None:
    assert scan_text("#!/bin/bash\nyum install -y httpd\nsystemctl start httpd\n") == []
    assert scrub_text("nothing here") == "nothing here"


def test_as_dict_shape() -> None:
    [f] = scan_text(f"key={ACCESS_KEY}")
    assert set(f.as_dict()) == {"finding_type", "location", "preview"}
