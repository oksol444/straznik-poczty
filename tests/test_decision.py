import pytest

from decision import OK, SPAM, WARNING, ThresholdError, decide, validate_thresholds

THRESHOLDS = {"spam": 0.87, "warning": 0.20}


@pytest.mark.parametrize("score, expected", [
    (0.95, SPAM),
    (0.87, SPAM),      # równy progowi spam
    (0.50, WARNING),
    (0.20, WARNING),   # równy progowi ostrzeżenia
    (0.19, OK),
    (0.0, OK),
])
def test_two_thresholds(score, expected):
    assert decide(score, THRESHOLDS) == expected


@pytest.mark.parametrize("thresholds", [
    None,
    {},
    {"spam": 0.9},                      # brak progu ostrzeżenia
    {"spam": 0.3, "warning": 0.6},      # ostrzeżenie wyżej niż spam
    {"spam": 1.0, "warning": 0.2},      # spam musi być < 1
    {"spam": 0.9, "warning": 0.0},      # ostrzeżenie musi być > 0
])
def test_invalid_thresholds_are_rejected(thresholds):
    # aplikacja nie może po cichu wrócić do progu 0,5
    with pytest.raises(ThresholdError):
        validate_thresholds(thresholds)
