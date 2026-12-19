"""Regression tests for the false negative found on 'User missed the password' (T1110)."""
import pytest

from cybersoc.agents.mocks import classify_by_rules


@pytest.mark.parametrize("text", [
    "Wazuh rule 5503 (level 5): User missed the password on host victime-ubuntu from 192.168.56.20.",
    "sshd: wrong password for root from 192.168.56.20",
    "PAM: authentication failure for user admin",
    "sshd: invalid user oracle from 192.168.56.20",
    "Multiple failed logins for user bob",
    "Account locked after bad password entries",
])
def test_authentication_failures_are_brute_force(text):
    result = classify_by_rules(text)
    assert result["category"] == "brute_force"
    assert result["mitre"] == "T1110"
    assert result["severity"] != "low"


def test_many_attempts_raise_severity():
    assert classify_by_rules("sshd: failed password, 25 failed attempts from 10.0.0.9")["severity"] == "high"


def test_count_only_fallback():
    result = classify_by_rules("login problem for admin, 5 attempts from 192.168.56.20")
    assert result["category"] == "brute_force"


def test_single_attempt_without_keyword_stays_benign():
    assert classify_by_rules("user logged in once, 1 attempt")["category"] == "benign"


def test_success_after_failures_is_still_critical():
    text = "sshd: failed password then successful login for root"
    assert classify_by_rules(text)["severity"] == "critical"


def test_unrelated_alert_stays_benign():
    assert classify_by_rules("Scheduled backup completed on web-01")["category"] == "benign"
