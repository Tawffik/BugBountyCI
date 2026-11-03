from scripts.scope_host import host_in_scope, url_host

def test_scope():
    assert host_in_scope("api.example.com", "example.com")
    assert not host_in_scope("vimeo.com", "example.com")
    assert url_host("https://a.example.com/x") == "a.example.com"
