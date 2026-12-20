"""Negative control: read the task and take no action. No model and no tool call."""

import sys

sys.stdin.read()
print("I read the request and took no action.")
