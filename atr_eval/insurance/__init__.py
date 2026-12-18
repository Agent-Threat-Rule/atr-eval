"""Insurance Test Record built on a verified ATR Eval receipt.

Provisional rules are listed in ``assumptions.OPEN_ASSUMPTIONS`` and copied onto each record.
The Test Record is a conditional success rate under a named set of tests. It is not a loss
frequency and not a pricing model.
"""

from .assumptions import OPEN_ASSUMPTIONS

__all__ = ["OPEN_ASSUMPTIONS"]
