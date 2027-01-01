import numpy as np
import pytest

from aidr import isolate, ml_score, pe_features
from aidr.ml_score import MLError, Model

LEVELS = {"service": {"threshold": 0.9}, "suspicious": {"threshold": 0.7}, "research": {"threshold": 0.5}}


class FakeExtractor:
    def process_raw_features(self, raw):
        return [0.0, 1.0, 2.0]


class FakeBooster:
    def __init__(self, score):
        self.score = score

    def predict(self, X):
        assert X.shape == (1, 3)
        if isinstance(self.score, Exception):
            raise self.score
        return np.array([self.score])


def raw(machine):
    return {"header": {"coff": {"machine": machine}}}


def test_i386_is_scored(monkeypatch):
    monkeypatch.setattr(isolate, "extract_pe_raw", lambda p, info=None, data=None: raw(ml_score.I386))
    assert Model(FakeBooster(0.95), LEVELS, FakeExtractor()).level_of("x") == "service"
    assert Model(FakeBooster(0.1), LEVELS, FakeExtractor()).level_of("x") is None


def test_not_i386_is_skipped(monkeypatch):
    monkeypatch.setattr(isolate, "extract_pe_raw", lambda p, info=None, data=None: raw("IMAGE_FILE_MACHINE_AMD64"))
    assert Model(FakeBooster(RuntimeError("불리면 안 됨")), LEVELS, FakeExtractor()).level_of("x") == "skip"


def test_feature_error_becomes_ml_error(monkeypatch):
    def boom(p, info=None, data=None):
        raise pe_features.FeatureError("크기 초과 (1바이트)")
    monkeypatch.setattr(isolate, "extract_pe_raw", boom)
    with pytest.raises(MLError):
        Model(FakeBooster(0.5), LEVELS, FakeExtractor()).level_of("x")


def test_predict_error_becomes_ml_error(monkeypatch):
    monkeypatch.setattr(isolate, "extract_pe_raw", lambda p, info=None, data=None: raw(ml_score.I386))
    with pytest.raises(MLError):
        Model(FakeBooster(ValueError("bad")), LEVELS, FakeExtractor()).level_of("x")