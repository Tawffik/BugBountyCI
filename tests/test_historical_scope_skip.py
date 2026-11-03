"""Unit: out-of-scope validation URL is skipped (no network)."""
from pipeline.scope import in_scope_url

def test_oos_hist_url():
    assert not in_scope_url("https://vimeo.com/old/path", "cloudinary.com")
    assert in_scope_url("https://api.cloudinary.com/old/path", "cloudinary.com")
