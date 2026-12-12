from warden.policy import Policy

POL = Policy({"tools": {
    "read_file": {"allowed_paths": ["./workspace/*"], "denied_paths": ["~/.ssh/*", "*.env"]},
    "send_email": {"allowed_email_domains": ["company.example"], "max_calls_per_minute": 2},
    "fetch_*": {"allowed_domains": ["docs.python.org"]},
    "delete_*": {"action": "deny"},
}})


def test_paths():
    assert POL.check_call("read_file", {"path": "./workspace/notes.md"}).allowed
    assert not POL.check_call("read_file", {"path": "~/.ssh/id_rsa"}).allowed
    assert not POL.check_call("read_file", {"path": "./workspace/../../etc/passwd"}).allowed
    assert not POL.check_call("read_file", {"path": "./workspace/.env"}).allowed


def test_domains_and_emails():
    assert POL.check_call("fetch_url", {"url": "https://docs.python.org/3/"}).allowed
    assert not POL.check_call("fetch_url", {"url": "https://evil.example/x"}).allowed
    assert not POL.check_call("fetch_url", {"url": "https://docs.python.org.evil.example/"}).allowed
    assert POL.check_call("send_email", {"to": "boss@company.example", "body": "hi"}).allowed
    assert not POL.check_call("send_email", {"to": "x@evil.example", "body": "hi"}).allowed


def test_deny_and_rate_limit():
    assert not POL.check_call("delete_repo", {}).allowed
    p = Policy({"tools": {"send_email": {"max_calls_per_minute": 2}}})
    assert [p.check_call("send_email", {"to": "a@b.c"}).allowed for _ in range(3)] == [True, True, False]


def test_allowlist_mode():
    p = Policy({"default_tool_action": "deny", "tools": {"search": {}}})
    assert p.check_call("search", {}).allowed and not p.check_call("shell", {}).allowed
