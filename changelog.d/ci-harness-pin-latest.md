### Changed

- The Windows-VM harness pin follows `latest` (v4.8.2) instead of v4.3.0, whose
  matrix lock upload ran before the lock's staging directory existed (ntfs#1621,
  fs-windows-test-harness#111).
