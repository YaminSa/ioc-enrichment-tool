from ioc_enrich.detector import detect_ioc_type


def test_ipv4():
    assert detect_ioc_type("8.8.8.8") == "ip"


def test_domain():
    assert detect_ioc_type("google.com") == "domain"


def test_md5():
    assert detect_ioc_type("44d88612fea8a8f36de82e1278abb02f") == "hash_md5"


def test_sha1():
    assert detect_ioc_type("da39a3ee5e6b4b0d3255bfef95601890afd80709") == "hash_sha1"


def test_sha256():
    assert detect_ioc_type(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    ) == "hash_sha256"


def test_whitespace_is_stripped():
    assert detect_ioc_type("  8.8.8.8  ") == "ip"


def test_garbage_is_unknown():
    assert detect_ioc_type("notarealindicator") == "unknown"
