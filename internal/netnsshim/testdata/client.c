// Test client: makes Envoy's calls for one upstream connection and prints what each returned.
//
//   client seq KEY FAMILY(4|6) NONBLOCK(0|1) BIND(wild|ADDR) CONNECT-ADDR
//   client plain FAMILY CONNECT-ADDR
//   client reuse KEY CONNECT-ADDR    a handed socket closed before its connect, then a plain one
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef SO_BINDTOIFINDEX
#define SO_BINDTOIFINDEX 62
#endif

static socklen_t addr(const char *s, struct sockaddr_storage *ss)
{
	char host[64];
	const char *colon;
	memset(ss, 0, sizeof(*ss));
	if (*s == '[') {
		const char *c = strchr(s, ']');
		snprintf(host, sizeof(host), "%.*s", (int)(c - s - 1), s + 1);
		colon = c + 1;
	} else {
		colon = strrchr(s, ':');
		snprintf(host, sizeof(host), "%.*s", (int)(colon - s), s);
	}
	struct sockaddr_in *a = (void *)ss;
	struct sockaddr_in6 *b = (void *)ss;
	if (inet_pton(AF_INET, host, &a->sin_addr) == 1) {
		a->sin_family = AF_INET;
		a->sin_port = htons(atoi(colon + 1));
		return sizeof(*a);
	}
	inet_pton(AF_INET6, host, &b->sin6_addr);
	b->sin6_family = AF_INET6;
	b->sin6_port = htons(atoi(colon + 1));
	return sizeof(*b);
}

static int rc(int r)
{
	return r < 0 ? -errno : r;
}

// finish completes a connect and prints the echo server's answer.
static void finish(int fd, int r)
{
	if (r == -EINPROGRESS) {
		struct pollfd p = { .fd = fd, .events = POLLOUT };
		int err = 0;
		socklen_t l = sizeof(err);
		poll(&p, 1, 3000);
		getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l);
		r = -err;
		fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
	}
	printf(" connected=%d", r);
	if (r != 0)
		return;
	char buf[128] = { 0 };
	write(fd, "ping\n", 5);
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	if (n > 0 && buf[n - 1] == '\n')
		buf[n - 1] = 0;
	printf(" echo=%s", n > 0 ? buf : "none");
}

int main(int argc, char **argv)
{
	struct sockaddr_storage ss;
	socklen_t l;
	char path[256];

	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc == 4 && !strcmp(argv[1], "plain")) {
		int fd = socket(atoi(argv[2]) == 6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
		l = addr(argv[3], &ss);
		int r = rc(connect(fd, (struct sockaddr *)&ss, l));
		printf("connect=%d", r);
		finish(fd, r);
		printf("\n");
		return 0;
	}
	int reuse = argc == 4 && !strcmp(argv[1], "reuse");
	if (!reuse && (argc != 7 || strcmp(argv[1], "seq")))
		return 2;
	const char *key = argv[2];
	int fam = reuse ? AF_INET : (atoi(argv[3]) == 6 ? AF_INET6 : AF_INET);
	int nonblock = reuse ? 1 : atoi(argv[4]);

	// Envoy opens its own namespace first: that path is not the prefix and must stay real.
	int own = open("/proc/thread-self/ns/net", O_RDONLY);
	struct stat st, null;
	stat("/dev/null", &null);
	fstat(own, &st);
	printf("own_real=%d", own >= 0 && st.st_rdev != null.st_rdev);
	snprintf(path, sizeof(path), "%s/%s", getenv("NETNS_SHIM_PREFIX"), key);
	int ns = open(path, O_RDONLY);
	printf(" open=%d", ns >= 0);
	int r = rc(setns(ns, CLONE_NEWNET));
	printf(" setns=%d", r);
	if (r != 0) {
		printf("\n");
		return 0;
	}
	int fd = socket(fam, SOCK_STREAM | SOCK_CLOEXEC | (nonblock ? SOCK_NONBLOCK : 0), 0);
	int idx = 0;
	l = sizeof(idx);
	getsockopt(fd, SOL_SOCKET, SO_BINDTOIFINDEX, &idx, &l);
	printf(" socket=%d dead=%d cloexec=%d", fd >= 0, idx == 1, (fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
	if (!reuse) {
		if (!strcmp(argv[5], "wild")) {
			memset(&ss, 0, sizeof(ss));
			ss.ss_family = fam;
			l = fam == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
		} else {
			l = addr(argv[5], &ss);
		}
		printf(" bind=%d", rc(bind(fd, (struct sockaddr *)&ss, l)));
	}
	printf(" leave=%d", rc(setns(own, CLONE_NEWNET)));
	if (reuse) {
		close(fd);
		int fd2 = socket(AF_INET, SOCK_STREAM, 0);
		printf(" same_fd=%d", dup2(fd2, fd) == fd); // the kernel hands out the lowest free number
		close(fd2);
	}
	l = addr(argv[reuse ? 3 : 6], &ss);
	r = rc(connect(fd, (struct sockaddr *)&ss, l));
	printf(" connect=%d", r);
	finish(fd, r);
	printf("\n");
	return 0;
}
