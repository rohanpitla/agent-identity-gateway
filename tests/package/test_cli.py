import pytest

from agent_identity_gateway.cli import main
from agent_identity_gateway.setup_script import vault_setup_script

PEM = "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----\n"
OK = {"clients": ["acme"], "public_key_pem": PEM, "issuer": "https://i", "audience": "a"}


@pytest.mark.parametrize(
    "bad",
    [
        {"clients": []},
        {"clients": ["*"]},
        {"clients": ["a'; rm -rf /"]},
        {"role": "x y"},
        {"kv_mount": 'secret" {} path "*'},
        {"auth_mount": "$(id)"},
        {"public_key_pem": PEM.replace("PUBLIC", "PRIVATE")},
        {"token_ttl_s": 0},
    ],
    ids=str,
)
def test_setup_script_rejects(bad):
    with pytest.raises(ValueError):
        vault_setup_script(**(OK | bad))


def test_setup_script_database_is_opt_in():
    assert "/creds/" not in vault_setup_script(**OK)
    assert 'path "database/creds/{{identity' in vault_setup_script(**OK, database_mount="database")


def test_check(vault, monkeypatch, capsys):
    monkeypatch.setenv("VAULT_ADDR", vault.url)
    monkeypatch.setenv("AIG_SESSION_JWT", "good:acme")
    own, other = "secret/data/clients/acme/crm", "secret/data/clients/bright/crm"
    assert main(["check", "--allow", own, "--deny", other]) == 0
    assert main(["check", "--allow", other]) == 1
    assert main(["check", "--deny", own]) == 1
    assert "not-a-real-key" not in capsys.readouterr().out
    monkeypatch.setenv("AIG_SESSION_JWT", "forged")
    assert main(["check"]) == 2
    assert vault.live == set()
