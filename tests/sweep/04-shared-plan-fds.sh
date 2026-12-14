# 4. In-process `patina sweep` shares a single read-only `.plan` FD per ELF image across all
#    `-j` worker threads (O(#images), never O(jobs * #images)) and raises soft `RLIMIT_NOFILE`
#    up to `min(rlim_max, 65536)` at startup while preserving exact determinism.
#@ tier=quick budget=45 slots=1.5
exec python3 -I "$(dirname "$0")/lib/shared_plan_fds.py"
