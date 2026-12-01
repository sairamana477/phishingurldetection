from app.ml.dataset_validation import validate_dataset


def write(tmp_path, text, name="d.csv"):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def _rows(n, label, fmt):
    return "\n".join(f"{fmt.format(i)},{label}" for i in range(n))


def test_valid_dataset_with_duplicates_conflicts_and_bad_rows(tmp_path):
    body = "URL,Status\n" + _rows(60, "legitimate", "https://site{0}.com/page") + "\n" + \
        _rows(60, "phishing", "http://login{0}.xyz/verify") + "\n" + \
        "https://site1.com/page,legitimate\n" \
        "HTTPS://SITE2.COM/page,legitimate\n" \
        "https://conflict.com/,legitimate\nhttps://conflict.com/,phishing\n" \
        "ftp://bad.example/x,phishing\n" \
        ",phishing\n" \
        "https://unlabeled.com/,maybe\n"
    res = validate_dataset(write(tmp_path, body))
    assert res.status == "VALID", res.errors
    assert res.url_column == "URL" and res.label_column == "Status"
    assert res.duplicate_count == 2
    assert res.conflicting_label_count == 2
    assert res.invalid_url_count == 1
    assert res.missing_count == 1
    assert res.invalid_label_count == 1
    assert res.label_distribution == {"phishing": 60, "legitimate": 60}
    assert set(res.clean.columns) == {"url", "label"}


def test_numeric_labels_require_explicit_mapping(tmp_path):
    body = "url,label\n" + _rows(60, 1, "https://a{0}.com/") + "\n" + _rows(60, 0, "http://b{0}.top/x")
    p = write(tmp_path, body)
    res = validate_dataset(p)
    assert res.status == "INVALID"
    assert any("numeric" in e.lower() for e in res.errors)
    # PhiUSIIL-style mapping: 0 = phishing, 1 = legitimate
    res2 = validate_dataset(p, phishing_value="0", legitimate_value="1")
    assert res2.status == "VALID"
    assert res2.label_distribution == {"phishing": 60, "legitimate": 60}


def test_missing_columns_and_too_small(tmp_path):
    res = validate_dataset(write(tmp_path, "foo,bar\n1,2\n"))
    assert res.status == "INVALID" and res.url_column is None
    small = "url,label\nhttps://a.com/,legitimate\nhttp://b.xyz/,phishing\n"
    res2 = validate_dataset(write(tmp_path, small, "s.csv"))
    assert res2.status == "INVALID"
    assert any("at least" in e for e in res2.errors)


def test_explicit_column_mapping(tmp_path):
    body = "link,verdict,extra\n" + _rows(60, "benign", "https://ok{0}.org/a") .replace(",benign", ",benign,x") + \
        "\n" + _rows(60, "malicious", "http://bad{0}.tk/a").replace(",malicious", ",malicious,y")
    res = validate_dataset(write(tmp_path, body), url_column="link", label_column="verdict")
    assert res.status == "VALID"
    assert res.label_mapping == {"benign": "legitimate", "malicious": "phishing"}
