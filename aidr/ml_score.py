"""PE 파일 하나를 ML 모델로 채점한다.

- 모델과 임계값은 저장소 바깥(C:\\airm\\models). 모델 해시가 thresholds.json과 다르면 쓰지 않는다 (load_checked)
- 32비트(I386)만 채점한다. 모델이 Win32 데이터로 학습됐기 때문. 나머지는 "대상 아님"
- 실패는 MLError로 올린다 → scanner가 검토 필요로 처리
- 점수와 임계값 숫자는 결과에 남기지 않는다 (단계 이름만)
"""
import numpy as np

from aidr import isolate, pe_features
from aidr.verdict import ml_level

I386 = "IMAGE_FILE_MACHINE_I386"


class MLError(Exception):
    pass


class Model:
    def __init__(self, booster, levels, extractor=None):
        self.booster = booster
        self.levels = levels
        self.extractor = extractor  # None이면 pe_features의 공식 추출기

    @classmethod
    def load(cls, models_dir):
        from aidr.ember_eval import load_checked  # lightgbm이 무거워서 쓸 때만
        booster, thresholds = load_checked(models_dir)
        return cls(booster, thresholds["levels"])

    def level_of(self, path, info=None):
        """파일 → ML 단계 이름 또는 None. 32비트가 아니면 "skip". 큰 파일은 본체만 (info["overlay_bytes"])."""
        try:
            raw = isolate.extract_pe_raw(path, info=info)  # 파싱은 작업 프로세스에서
        except pe_features.FeatureError as e:
            raise MLError(str(e)) from None
        machine = raw.get("header", {}).get("coff", {}).get("machine")
        if machine != I386:
            return "skip"
        extractor = self.extractor or pe_features._get_extractor()
        try:
            vec = np.asarray(extractor.process_raw_features(raw), dtype=np.float32)
            score = float(self.booster.predict(vec.reshape(1, -1))[0])
        except Exception as e:  # 외부 라이브러리 예외를 모두 실패로
            raise MLError(f"점수 계산 실패: {type(e).__name__}") from None
        return ml_level(score, self.levels)