Release-wise supported kernel metrics: https://docs.portworx.com/portworx-enterprise/support-matrix/supported-kernels

- 87eb05b Return 0 instead of -EINVAL from a successful userspace IO resume (PXD_RESUME). Since v3.7.2, PX 3.7.1 and earlier aborted px-storage on a snapshot, cloudsnap or clone of a fastpath-active volume (PWX-65372)
