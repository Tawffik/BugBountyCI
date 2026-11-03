from scripts.run_github_exposure_slice import keep_github_hit

def test_keep_org_and_secret_path():
    ok, _ = keep_github_hit(
        "cloudinary-community/gatsby-transformer-cloudinary",
        "demo/.env.EXAMPLE",
        "https://github.com/cloudinary-community/gatsby-transformer-cloudinary/blob/x/demo/.env.EXAMPLE",
        "cloudinary.com",
    )
    assert ok
    ok2, _ = keep_github_hit("random/app", "src/main.js", "https://github.com/x", "cloudinary.com")
    assert not ok2
    ok3, _ = keep_github_hit("acme/app", ".env.production", "https://github.com/x", "example.com")
    assert ok3  # secret path under domain-scoped query
