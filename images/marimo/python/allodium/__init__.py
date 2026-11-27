"""Allodium helpers for notebook code.

    import allodium
    conn = allodium.trino("<warehouse id>", catalog="lakehouse")

The connection queries the warehouse as the notebook's owner; a marimo SQL
cell takes it as its engine.
"""

from allodium_kernel.client import AllodiumError, NotSignedIn, SignerUnavailable, trino

__all__ = ["AllodiumError", "NotSignedIn", "SignerUnavailable", "trino"]
