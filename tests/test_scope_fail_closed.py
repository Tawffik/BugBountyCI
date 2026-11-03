
from pipeline.scope import in_scope_host, in_scope_url, require_in_scope_url

def test_oos_vimeo():
    assert not require_in_scope_url("https://vimeo.com/api/v2/video", "cloudinary.com")
    assert require_in_scope_url("https://admin.cloudinary.com/console", "cloudinary.com")

def test_empty_target_blocks():
    assert not in_scope_url("https://example.com/", "")

from pipeline.scope import redirect_target_in_scope

def test_redirect_oos():
    assert not redirect_target_in_scope("https://evil.com/x", "example.com", "https://api.example.com/")
    assert redirect_target_in_scope("/path", "example.com", "https://api.example.com/a")
    assert redirect_target_in_scope("https://api.example.com/b", "example.com")
