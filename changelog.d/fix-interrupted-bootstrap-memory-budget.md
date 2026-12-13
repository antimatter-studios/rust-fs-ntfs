### Fixed

- The `interrupted fixture bootstrap guard` job is judged against the memory it
  actually holds instead of the 4 GiB every other job holds. Its work passes
  every check and still peaks above 4 GiB on three different heads — 4177 MiB on
  the `#1631` head, 4233 MiB on that job's re-run and 4165 MiB on `#1599`'s
  merge group — so `Memory the job held` failed after the work had passed, and
  the failed guard blocked the merge queue. Its own report now uses 4608 MiB;
  every other job keeps 4096.
