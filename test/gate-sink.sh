# Test sink: two-FIFO gate. The test opening $1.in proves the daemon is inside this
# sink (so not reading inotify); opening $1.out releases it. Distinct FIFOs avoid
# reopen-before-EOF races of a single FIFO.
cat "$1.in" > /dev/null; cat "$1.out" > /dev/null
