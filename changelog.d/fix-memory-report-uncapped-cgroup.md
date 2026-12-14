### Fixed

- The memory report no longer fails a job whose runner puts no cap on the
  cgroup it samples. Where the runner caps the job at the limit the workflow
  names, the cgroup is the job; where it does not, the cgroup is a parent that
  sums every job inside it, and the figure is not this job's. Five heads failed
  that way — 4165, 4177, 4231 and 4233 MiB with every step passing, on runner
  services whose `memory.max` is `max` — while this job's own work measures
  655 MiB whole, scripts and tests together, on a host with PowerShell and
  PyYAML installed. The figure is still printed, with the reason it is not
  judged, and a job on a capped runner still fails over its limit.
