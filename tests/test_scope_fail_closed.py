
from pipeline.scope import in_scope_host, in_scope_url, require_in_scope_url

def test_oos_vimeo():
    assert not require_in_scope_url("https://vimeo.com/api/v2/video", "cloudinary.com")
    assert require_in_scope_url("https://admin.cloudinary.com/console", "cloudinary.com")

def test_empty_target_blocks():
    assert not in_scope_url("https://example.com/", "")
