"""Tag handling for the insurance acceptance features."""

from __future__ import annotations

import pytest

_SKIP = {
    "skip_p7": "T56: P7 insurer-internal mock is not produced. OA-12 leaves the owner and the schedule undecided.",
    "skip_deck_page8": "T44: deck page 8 is open (OA-2). This repository has no deck to edit, and the check must not invent one.",
    "skip_release": "T57: release packaging is not in this repository; poc/verify_040.py is absent.",
}


def pytest_bdd_apply_tag(tag, function):
    reason = _SKIP.get(tag)
    if reason:
        pytest.mark.skip(reason=reason)(function)
    return True


@pytest.fixture
def ctx():
    return {}
