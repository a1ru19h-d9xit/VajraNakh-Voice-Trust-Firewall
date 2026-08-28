from app.evaluation import compute_metrics

def test_perfect_scores_have_zero_eer_and_min_dcf():
    m = compute_metrics([1,1,0,0], [3.0,2.0,-2.0,-3.0])
    assert m.eer == 0
    assert m.min_dcf == 0

def test_metrics_validate_labels():
    try: compute_metrics([1,2],[0.2,0.4])
    except ValueError as exc: assert "labels" in str(exc)
    else: raise AssertionError("Expected ValueError")
