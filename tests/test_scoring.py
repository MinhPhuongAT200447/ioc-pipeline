import math
from ioc.scoring import (vt_ratio, components, s_base, score_poly, score_exp,
                         PARAMS, W_S, W_V, W_A)


def test_poly_endpoints():
    p = PARAMS["ip"]
    assert score_poly(80, 0, p["tau"], p["delta"]) == 80
    assert score_poly(80, p["tau"], p["tau"], p["delta"]) == 0


def test_poly_half_life():
    p = PARAMS["ip"]
    t_half = p["tau"] * 0.5 ** p["delta"]
    assert math.isclose(score_poly(100, t_half, p["tau"], p["delta"]), 50, rel_tol=1e-6)


def test_exp_half_life():
    p = PARAMS["sha256"]
    t_half = p["tau"] * 0.5 ** p["delta"]
    assert math.isclose(score_exp(100, t_half, p["tau"], p["delta"]), 50, rel_tol=1e-6)


def test_vt_ratio_includes_undetected():
    assert math.isclose(vt_ratio({"malicious": 30, "undetected": 24, "harmless": 0}), 30 / 54)
    assert vt_ratio({"timeout": 3}) is None


def test_missing_components_dropped():
    assert math.isclose(s_base(0.5, None, None), 50)
    assert math.isclose(s_base(1.0, 1.0, 1.0), 100)
    assert s_base(None, None, None) is None


def test_equal_weights():
    assert W_S == W_V == W_A


def test_abuseipdb_zero_reports_is_missing():
    ab0 = '{"data": {"abuseConfidenceScore": 0, "totalReports": 0}}'
    ab5 = '{"data": {"abuseConfidenceScore": 80, "totalReports": 5}}'
    assert components(0.5, None, ab0)[2] is None
    assert math.isclose(components(0.5, None, ab5)[2], 0.8)