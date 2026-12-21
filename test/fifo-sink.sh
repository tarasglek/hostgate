# Test sink: copy the names file ($2) into the FIFO ($1); blocks until the test reads it.
cat "$2" > "$1"
