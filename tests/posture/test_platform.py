"""Runs on every supported Python: doctor states the posture Python floor instead of failing obscurely."""

from __future__ import annotations

import sys

from src.posture.doctor import run_doctor
from src.posture.service import ServiceContext


def test_python_requirement_is_reported(posture_home):
    checks = {check["name"]: check for check in run_doctor(ServiceContext.from_env())["checks"]}
    expected = "ok" if sys.version_info >= (3, 11) else "fail"
    assert checks["python"]["status"] == expected
