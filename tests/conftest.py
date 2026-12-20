"""Keep test runs away from the operator's real ATR Eval home (signing key, agent logins)."""

import os
import tempfile

# Step definitions for features/*.feature. Loaded here because pytest 9 refuses
# pytest_plugins in a nested conftest. The fixtures are named pytestbdd_stepdef_*.
try:
    import pytest_bdd  # noqa: F401
except ImportError:  # the rest of the suite still runs without the acceptance plugin
    pass
else:
    pytest_plugins = ["tests.insurance.step_defs"]

os.environ.setdefault("ATR_EVAL_HOME", tempfile.mkdtemp(prefix="atr-eval-test-home-"))
os.environ.pop("ATR_EVAL_SIGNING_KEY", None)
os.environ.pop("ATR_EVAL_SIGNING_KEY_FILE", None)
