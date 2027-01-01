### Fixed

- **Salvage walks cross LZNT1 compression units split across disk ranges.** A
  compressed unit whose allocated clusters are not contiguous rebuilds through
  the ranged salvage walk and decodes byte for byte across the gap, while the
  single-range walk keeps the prefix and reports the break.
