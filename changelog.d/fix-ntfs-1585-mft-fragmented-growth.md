### Fixed

- **A full `$MFT` grows on a volume whose free space is fragmented.** Growing `$MFT` for 64 more records took only one contiguous free run, so a volume with enough free clusters, none of them in one run that long, refused every new file once `$MFT` was full. Growth now takes as many runs as the free space has, zeroes each before record zero's run list names it, and gives every cluster back when it is refused. With fewer free clusters than the growth needs, the refusal is "no N free clusters for $MFT growth", reported as no space, and changes nothing.
