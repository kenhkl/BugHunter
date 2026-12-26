"""P1-3 测试：鉴权工具、租户校验与限流器"""


class TestSecurityUtils:
    def test_tenant_id_validation(self):
        from app.core.security import is_valid_tenant_id

        assert is_valid_tenant_id("default")
        assert is_valid_tenant_id("tenant-a_1.2")
        assert not is_valid_tenant_id("")
        assert not is_valid_tenant_id("bad tenant!")
        assert not is_valid_tenant_id("a" * 65)

    def test_jwt_roundtrip(self):
        from app.core.security import create_access_token, verify_token

        token = create_access_token({"sub": "tester", "tenant_id": "t1"})
        payload = verify_token(token)
        assert payload is not None
        assert payload["sub"] == "tester"
        assert payload["tenant_id"] == "t1"

    def test_verify_invalid_token(self):
        from app.core.security import verify_token

        assert verify_token("not-a-valid-token") is None

    def test_rate_limiter(self):
        from app.core.security import RateLimiter

        limiter = RateLimiter()
        assert limiter.allow("k", 2) is True
        assert limiter.allow("k", 2) is True
        assert limiter.allow("k", 2) is False
        assert limiter.allow("other", 2) is True
        assert limiter.allow("k", 0) is True
        limiter.reset()
        assert limiter.allow("k", 2) is True
