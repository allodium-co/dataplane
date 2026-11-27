"""Kernel identity for the marimo tool image.

Two halves share this package:

* ``allodium_kernel.identity`` is the identity sidecar, a second container
  from this image under its own uid. It holds the pod's DPoP key and the
  user's tokens, signs the user in through the IdP, keeps the access token
  fresh, and signs a proof for each request the kernel makes.
* ``allodium_kernel.client`` is what notebook code imports (re-exported as
  ``allodium``): a Trino connection whose requests carry the headers the
  sidecar signs.

This module imports neither, so the sidecar never loads the Trino client and
the kernel never loads the sidecar's servers.
"""
