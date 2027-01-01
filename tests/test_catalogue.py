from cardhouse.catalogue import CATALOGUE, CATALOGUE_BY_ID, concepts, concepts_and_leftovers


def test_catalogue_entries_and_phrases_lowercase():
    assert len(CATALOGUE) == 22
    for ctrl in CATALOGUE:
        assert ctrl.id.startswith("C-")
        assert ctrl.title
        assert ctrl.phrases
        for phrase in ctrl.phrases:
            assert phrase == phrase.lower()
    assert "C-MFA" in CATALOGUE_BY_ID
    assert "C-SCAN" in CATALOGUE_BY_ID


def test_concepts_longest_phrase_wins_and_consumes_words():
    assert concepts("web application firewall") == ["C-WAF"]
    assert concepts("Web-Application-Firewall") == ["C-WAF"]
    assert concepts("Firewall rules") == ["C-FIREWALL"]
    assert concepts("Web application firewall and firewall rules") == ["C-WAF", "C-FIREWALL"]
    assert concepts("Multi-factor authentication") == ["C-MFA"]
    assert concepts("endpoint detection and response") == ["C-EDR"]
    assert concepts("User access review") == ["C-ACCESS-REVIEW"]


def test_concepts_whole_words_hyphens_and_dedup():
    # Whole-word matching: substrings inside unrelated words must not match.
    assert concepts("pamphlet") == []
    assert concepts("avocado") == []
    assert concepts("https://example.com and tls") == ["C-ENCRYPT-TRANSIT"]
    # Hyphens and spaces treated alike.
    assert concepts("multi factor sign in") == ["C-MFA"]
    assert concepts("anti virus and single sign on") == ["C-AV", "C-SSO"]
    # Order preserved and duplicates collapsed.
    assert concepts("Only reachable over the VPN with 2FA and VPN") == ["C-VPN", "C-MFA"]
    assert concepts("Vulnerability scans and encryption at rest") == ["C-SCAN", "C-ENCRYPT-REST"]


def test_split_encryption_and_password_controls_and_leftovers():
    assert concepts("data at rest encryption") == ["C-ENCRYPT-REST"]
    assert concepts("BitLocker full disk encryption") == ["C-ENCRYPT-DISK"]
    assert concepts("TDE database encryption") == ["C-ENCRYPT-DB"]
    assert concepts("password policy") == ["C-PASSWORD"]
    assert concepts("password length and password complexity") == ["C-PASSWORD-LENGTH"]
    assert concepts("password rotation and password expiry") == ["C-PASSWORD-ROTATION"]
    # Longest match wins cleanly without crashing on overlapping phrases.
    assert concepts("disk encryption at rest") == ["C-ENCRYPT-REST"]
    ids, leftovers = concepts_and_leftovers("VPN for Oracle Forms")
    assert ids == ["C-VPN"]
    assert leftovers == ["for", "oracle", "forms"]
