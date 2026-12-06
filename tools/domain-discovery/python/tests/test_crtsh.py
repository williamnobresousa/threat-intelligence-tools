from domain_discovery.crtsh import extract_names

def test_extracts_newline_separated_sans_and_removes_wildcard_prefix():
    assert extract_names("*.Example.com\nwww.example.com\nexample.com\n") == ["example.com", "www.example.com"]

def test_ignores_empty_lines_and_deduplicates():
    assert extract_names("a.example.com\na.example.com\n\n") == ["a.example.com"]
