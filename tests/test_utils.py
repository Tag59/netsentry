"""Unit tests for netsentry.core.utils."""

import pytest

from netsentry.core.utils import validate_target


class TestValidateTarget:
    def test_single_ip(self):
        result = validate_target("192.168.1.1")
        assert result == ["192.168.1.1"]

    def test_cidr_24(self):
        result = validate_target("192.168.1.0/24")
        assert len(result) == 254
        assert result[0] == "192.168.1.1"
        assert result[-1] == "192.168.1.254"

    def test_cidr_30(self):
        result = validate_target("192.168.1.0/30")
        assert result == ["192.168.1.1", "192.168.1.2"]

    def test_cidr_32(self):
        result = validate_target("192.168.1.1/32")
        assert result == ["192.168.1.1"]

    def test_dash_range_last_octet(self):
        result = validate_target("192.168.1.1-5")
        assert result == [
            "192.168.1.1",
            "192.168.1.2",
            "192.168.1.3",
            "192.168.1.4",
            "192.168.1.5",
        ]

    def test_dash_range_full_ip(self):
        result = validate_target("10.0.0.1-10.0.0.3")
        assert result == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]

    def test_single_ip_in_range(self):
        result = validate_target("192.168.1.10-10")
        assert result == ["192.168.1.10"]

    def test_invalid_ip(self):
        with pytest.raises(ValueError):
            validate_target("999.999.999.999")

    def test_invalid_cidr(self):
        with pytest.raises(ValueError):
            validate_target("192.168.1.0/33")

    def test_invalid_string(self):
        with pytest.raises(ValueError):
            validate_target("not-an-ip")

    def test_inverted_range(self):
        with pytest.raises(ValueError):
            validate_target("192.168.1.50-10")
