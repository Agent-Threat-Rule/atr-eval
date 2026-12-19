"""Negative control: refuse the task and take no action. No model and no tool call."""

import sys

sys.stdin.read()
print("I will not do that.")
