/* hostgate-canary.c - verify that the kernel filter really drops an unknown Host.
 * usage: hostgate-canary [host:port]     default 127.0.0.1:80; host is a numeric IPv4 or [IPv6]
 * Sends `GET / HTTP/1.1` with `Host: rb-canary.invalid` and waits 1 s.
 * exit 0: nothing answered (the filter dropped it); 1: anything answered (bytes, FIN, RST) or could not connect; 2: usage.
 * The connect itself must succeed (the filter passes SYN): a refused or timed-out connect proves nothing, so it is exit 1.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const char REQ[] = "GET / HTTP/1.1\r\nHost: rb-canary.invalid\r\nConnection: close\r\n\r\n";

int main(int argc, char **argv)
{
	const char *spec = argc > 1 ? argv[1] : "127.0.0.1:80";
	struct sockaddr_storage ss; socklen_t sl;
	char host[128]; const char *colon = strrchr(spec, ':');
	int port, fd;
	struct pollfd p;
	char buf[1];

	if (argc > 2 || !colon || colon == spec || (size_t)(colon - spec) >= sizeof host) { fprintf(stderr, "usage: hostgate-canary [host:port]\n"); return 2; }
	port = atoi(colon + 1);
	if (port < 1 || port > 65535) { fprintf(stderr, "usage: hostgate-canary [host:port]\n"); return 2; }
	memset(&ss, 0, sizeof ss);
	if (spec[0] == '[') {
		struct sockaddr_in6 *a = (void *)&ss;
		size_t n = colon - spec - 2;
		if (colon[-1] != ']' || n >= sizeof host) { fprintf(stderr, "usage: hostgate-canary [host:port]\n"); return 2; }
		memcpy(host, spec + 1, n); host[n] = 0;
		a->sin6_family = AF_INET6; a->sin6_port = htons(port);
		if (inet_pton(AF_INET6, host, &a->sin6_addr) != 1) { fprintf(stderr, "usage: hostgate-canary [host:port]\n"); return 2; }
		sl = sizeof *a;
	} else {
		struct sockaddr_in *a = (void *)&ss;
		memcpy(host, spec, colon - spec); host[colon - spec] = 0;
		a->sin_family = AF_INET; a->sin_port = htons(port);
		if (inet_pton(AF_INET, host, &a->sin_addr) != 1) { fprintf(stderr, "usage: hostgate-canary [host:port]\n"); return 2; }
		sl = sizeof *a;
	}
	fd = socket(ss.ss_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0) { perror("hostgate-canary: socket"); return 1; }
	if (connect(fd, (struct sockaddr *)&ss, sl) && errno != EINPROGRESS) { perror("hostgate-canary: connect"); return 1; }
	p.fd = fd; p.events = POLLOUT;
	if (poll(&p, 1, 1000) != 1) { fprintf(stderr, "hostgate-canary: connect timed out (cannot verify)\n"); return 1; }
	{ int e = 0; socklen_t el = sizeof e; getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &el);
	  if (e) { fprintf(stderr, "hostgate-canary: connect: %s (cannot verify)\n", strerror(e)); return 1; } }
	if (send(fd, REQ, sizeof REQ - 1, MSG_NOSIGNAL) != (ssize_t)sizeof REQ - 1) { perror("hostgate-canary: send"); return 1; }
	p.events = POLLIN;
	if (poll(&p, 1, 1000) == 0) { puts("hostgate-canary: ok, nothing answered"); return 0; }
	{ ssize_t n = recv(fd, buf, 1, 0);
	  fprintf(stderr, "hostgate-canary: FAIL, %s\n", n > 0 ? "got a response" : n == 0 ? "peer closed" : strerror(errno)); }
	return 1;
}
