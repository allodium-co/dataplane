# The updater owns the platform charts. These addresses are released from state
# without an uninstall, so what Helm installed keeps running and the updater
# takes it over in place.
removed {
  from = helm_release.pl_issuer

  lifecycle {
    destroy = false
  }
}

removed {
  from = helm_release.pl_storage

  lifecycle {
    destroy = false
  }
}

removed {
  from = helm_release.pl_compute

  lifecycle {
    destroy = false
  }
}
