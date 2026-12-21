# e2e test sink: copy the names file ($2) into FIFO $1; blocks until the test reads it.
cat "$2" > "$1"
