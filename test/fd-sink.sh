# Test sink: count inherited inotify fds into $1 (must be 0).
n=0; for f in /proc/$$/fd/*; do case $(readlink "$f") in *inotify*) n=$((n+1));; esac; done; echo $n > "$1"
