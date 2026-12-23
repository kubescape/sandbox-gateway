// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Kubescape Authors
//
// LD_PRELOAD shim for stock Envoy: upstream connections from a pod's network namespace with no
// capability. Envoy's execInNetworkNamespace does, per upstream connection: open(<netns path>),
// setns, create the connection (socket, options, bind), setns back, and later connect. Here:
//
//   open(<prefix>/<key>)   remembers <key> (the downstream "ip:port", then the listener port) and returns /dev/null
//   setns, entering        asks the connector for a socket already connecting from the pod
//   socket                 hands that socket out
//   bind(any, port 0)      no-op on it
//   connect(<dst>)         EINPROGRESS on it; the connector already started the connect
//   setns, leaving         back to the thread's own namespace, which it never left
//
// The connector, outside the gateway pod, decides everything. This shim is not a boundary.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef SO_BINDTOIFINDEX
#define SO_BINDTOIFINDEX 62
#endif
#ifndef SO_COOKIE
#define SO_COOKIE 57
#endif

#define KEY_MAX 128
#define TABLE_SIZE 1024

struct dst {
	struct sockaddr_storage sa;
	socklen_t len;
};

// Per thread: the key open() saw, and the virtual namespace setns() entered.
static __thread int pending, active, stash = -1;
static __thread char key[KEY_MAX];
static __thread struct dst stash_dst;

// Handed-out sockets until their connect(), by fd; the cookie tells a reused fd number apart.
static struct entry {
	int fd;
	uint64_t cookie;
	struct dst dst;
} table[TABLE_SIZE];
// table_len is written under table_mu, atomically, so table_get may read it without the lock.
static int table_len, table_next;
static pthread_mutex_t table_mu = PTHREAD_MUTEX_INITIALIZER;

static const char *prefix, *connector;
static size_t prefix_len;
static int (*real_open)(const char *, int, ...);
static int (*real_open64)(const char *, int, ...);
static int (*real_setns)(int, int);
static int (*real_socket)(int, int, int);
static int (*real_bind)(int, const struct sockaddr *, socklen_t);
static int (*real_connect)(int, const struct sockaddr *, socklen_t);
static pthread_once_t once = PTHREAD_ONCE_INIT;

static void load(void)
{
	real_open = dlsym(RTLD_NEXT, "open");
	real_open64 = dlsym(RTLD_NEXT, "open64");
	real_setns = dlsym(RTLD_NEXT, "setns");
	real_socket = dlsym(RTLD_NEXT, "socket");
	real_bind = dlsym(RTLD_NEXT, "bind");
	real_connect = dlsym(RTLD_NEXT, "connect");
	prefix = getenv("NETNS_SHIM_PREFIX");
	connector = getenv("NETNS_SHIM_CONNECTOR");
	prefix_len = prefix ? strlen(prefix) : 0;
	if (prefix_len == 0 || !connector || !*connector)
		prefix = NULL;
}

static void init(void)
{
	pthread_once(&once, load);
}

static uint64_t cookie_of(int fd)
{
	uint64_t c = 0;
	socklen_t l = sizeof(c);

	if (getsockopt(fd, SOL_SOCKET, SO_COOKIE, &c, &l) < 0)
		return 0;
	return c;
}

static void table_put(int fd, const struct dst *d)
{
	uint64_t c = cookie_of(fd);
	int i;

	pthread_mutex_lock(&table_mu);
	for (i = 0; i < table_len && table[i].fd != fd; i++)
		;
	if (i == table_len) {
		if (table_len < TABLE_SIZE)
			__atomic_store_n(&table_len, table_len + 1, __ATOMIC_RELAXED);
		else
			i = table_next++ % TABLE_SIZE; // full of entries never connected: drop the oldest
	}
	table[i].fd = fd;
	table[i].cookie = c;
	table[i].dst = *d;
	pthread_mutex_unlock(&table_mu);
}

// table_get finds fd's entry, dropping it when take is set or the fd number now names another socket.
static int table_get(int fd, struct dst *out, int take)
{
	int i, found = 0;

	if (__atomic_load_n(&table_len, __ATOMIC_RELAXED) == 0)
		return 0;
	uint64_t c = cookie_of(fd);
	pthread_mutex_lock(&table_mu);
	for (i = 0; i < table_len; i++) {
		if (table[i].fd != fd)
			continue;
		found = c != 0 && table[i].cookie == c;
		if (found && out)
			*out = table[i].dst;
		if (!found || take) {
			table[i] = table[table_len - 1];
			__atomic_store_n(&table_len, table_len - 1, __ATOMIC_RELAXED);
		}
		break;
	}
	pthread_mutex_unlock(&table_mu);
	return found;
}

// parse_dst reads "a.b.c.d:port" or "[v6]:port".
static int parse_dst(const char *s, struct dst *d)
{
	char host[INET6_ADDRSTRLEN];
	const char *colon;
	char *end;
	unsigned long port;
	size_t n;

	memset(d, 0, sizeof(*d));
	if (*s == '[') {
		const char *close = strchr(s, ']');
		if (!close || close[1] != ':')
			return -1;
		n = close - s - 1;
		colon = close + 1;
		s++;
	} else {
		colon = strrchr(s, ':');
		if (!colon)
			return -1;
		n = colon - s;
	}
	if (n == 0 || n >= sizeof(host))
		return -1;
	memcpy(host, s, n);
	host[n] = 0;
	errno = 0;
	port = strtoul(colon + 1, &end, 10);
	if (errno || *end || colon[1] == 0 || port == 0 || port > 65535)
		return -1;
	struct sockaddr_in *s4 = (struct sockaddr_in *)&d->sa;
	struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&d->sa;
	if (inet_pton(AF_INET, host, &s4->sin_addr) == 1) {
		s4->sin_family = AF_INET;
		s4->sin_port = htons(port);
		d->len = sizeof(*s4);
		return 0;
	}
	if (inet_pton(AF_INET6, host, &s6->sin6_addr) == 1) {
		s6->sin6_family = AF_INET6;
		s6->sin6_port = htons(port);
		d->len = sizeof(*s6);
		return 0;
	}
	return -1;
}

static int same_dst(const struct sockaddr *sa, socklen_t len, const struct dst *d)
{
	if (sa->sa_family != d->sa.ss_family)
		return 0;
	if (sa->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
		const struct sockaddr_in *a = (const void *)sa, *b = (const void *)&d->sa;
		return a->sin_port == b->sin_port && a->sin_addr.s_addr == b->sin_addr.s_addr;
	}
	if (sa->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
		const struct sockaddr_in6 *a = (const void *)sa, *b = (const void *)&d->sa;
		return a->sin6_port == b->sin6_port && !memcmp(&a->sin6_addr, &b->sin6_addr, 16);
	}
	return 0;
}

static int is_wildcard(const struct sockaddr *sa, socklen_t len)
{
	if (sa->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
		const struct sockaddr_in *a = (const void *)sa;
		return a->sin_port == 0 && a->sin_addr.s_addr == htonl(INADDR_ANY);
	}
	if (sa->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
		const struct sockaddr_in6 *a = (const void *)sa;
		return a->sin6_port == 0 && IN6_IS_ADDR_UNSPECIFIED(&a->sin6_addr);
	}
	return 0;
}

// ask_once sends "socket <k's first n_key bytes>" to the connector and returns a socket fd and its destination, or -errno.
static int ask_once(const char *k, int n_key, struct dst *d)
{
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	struct timeval tv = { .tv_sec = 2 };
	char line[KEY_MAX + 16], reply[160], cbuf[CMSG_SPACE(4 * sizeof(int))];
	size_t got = 0;
	int s, fd = -1, e;

	if (strlen(connector) >= sizeof(a.sun_path))
		return -ENAMETOOLONG;
	strcpy(a.sun_path, connector);
	s = real_socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s < 0)
		return -errno;
	setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	int n = snprintf(line, sizeof(line), "socket %.*s\n", n_key, k);
	if (real_connect(s, (struct sockaddr *)&a, sizeof(a)) < 0 || send(s, line, n, MSG_NOSIGNAL) != n)
		goto fail;
	while (got < sizeof(reply) - 1 && !memchr(reply, '\n', got)) {
		struct iovec iov = { .iov_base = reply + got, .iov_len = sizeof(reply) - 1 - got };
		struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof(cbuf) };
		ssize_t r = recvmsg(s, &m, MSG_CMSG_CLOEXEC);
		if (r < 0)
			goto fail;
		if (r == 0) {
			errno = ECONNRESET;
			goto fail;
		}
		for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
			if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
				continue;
			int *fds = (int *)CMSG_DATA(c), nfd = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
			for (int i = 0; i < nfd; i++) {
				if (fd < 0)
					fd = fds[i];
				else
					close(fds[i]);
			}
		}
		got += r;
	}
	close(s);
	s = -1;
	reply[got] = 0;
	char *nl = strchr(reply, '\n');
	if (!nl) {
		errno = EPROTO;
		goto fail;
	}
	*nl = 0;
	if (!strncmp(reply, "err ", 4)) {
		int v = atoi(reply + 4);
		errno = v > 0 ? v : EPERM;
		goto fail;
	}
	int dom = -1, typ = -1;
	socklen_t l = sizeof(dom);
	if (strncmp(reply, "ok ", 3) || fd < 0 || parse_dst(reply + 3, d) < 0 ||
	    getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &dom, &l) < 0 || dom != d->sa.ss_family ||
	    (l = sizeof(typ), getsockopt(fd, SOL_SOCKET, SO_TYPE, &typ, &l)) < 0 || typ != SOCK_STREAM) {
		errno = EPROTO;
		goto fail;
	}
	return fd;
fail:
	e = errno ? errno : EPROTO;
	if (s >= 0)
		close(s);
	if (fd >= 0)
		close(fd);
	return -e;
}

// ask sends the key; a connector that refuses its listener port with EINVAL (node-agent before it took one) is asked without.
static int ask(const char *k, struct dst *d)
{
	const char *sp = strchr(k, ' ');
	int fd = ask_once(k, strlen(k), d);

	if (fd == -EINVAL && sp)
		fd = ask_once(k, sp - k, d);
	return fd;
}

static int intercept_open(const char *path)
{
	init();
	if (!prefix || !path || strncmp(path, prefix, prefix_len) || path[prefix_len] != '/')
		return -1;
	const char *k = path + prefix_len + 1;
	if (!*k || strlen(k) >= KEY_MAX || strchr(k, '/'))
		return -1;
	strcpy(key, k);
	pending = 1;
	return real_open("/dev/null", O_RDONLY | O_CLOEXEC);
}

// has_mode: only these flags pass a mode argument.
static int has_mode(int flags)
{
	return (flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE;
}

int open(const char *path, int flags, ...)
{
	int fd = intercept_open(path);
	if (fd >= 0)
		return fd;
	if (!has_mode(flags))
		return real_open(path, flags);
	va_list ap;
	va_start(ap, flags);
	mode_t mode = va_arg(ap, mode_t);
	va_end(ap);
	return real_open(path, flags, mode);
}

int open64(const char *path, int flags, ...)
{
	int fd = intercept_open(path);
	if (fd >= 0)
		return fd;
	if (!has_mode(flags))
		return real_open64(path, flags);
	va_list ap;
	va_start(ap, flags);
	mode_t mode = va_arg(ap, mode_t);
	va_end(ap);
	return real_open64(path, flags, mode);
}

// netns_shim_loaded lets netns-connector-check -shim tell that this shim is preloaded.
int netns_shim_loaded(void)
{
	return 1;
}

// setns asks the connector on entering: Envoy turns a failed setns into a failed connection,
// but a failed socket() into a crash (1.40.2).
int setns(int fd, int nstype)
{
	init();
	if (nstype == CLONE_NEWNET && pending) {
		pending = 0;
		int s = ask(key, &stash_dst);
		if (s < 0) {
			errno = -s;
			return -1;
		}
		stash = s;
		active = 1;
		return 0;
	}
	if (nstype == CLONE_NEWNET && active) {
		active = 0;
		if (stash >= 0)
			close(stash);
		stash = -1;
		return 0;
	}
	return real_setns(fd, nstype);
}

// dead is a socket bound to lo, which needs no capability and reaches nothing.
static int dead(int domain, int type, int protocol)
{
	int fd = real_socket(domain, type, protocol), lo = 1;
	if (fd >= 0 && setsockopt(fd, SOL_SOCKET, SO_BINDTOIFINDEX, &lo, sizeof(lo)) < 0) {
		close(fd);
		errno = EPERM;
		return -1;
	}
	return fd;
}

int socket(int domain, int type, int protocol)
{
	init();
	if (!active || (domain != AF_INET && domain != AF_INET6) || (type & 0xf) != SOCK_STREAM)
		return real_socket(domain, type, protocol);
	int fd = stash;
	stash = -1;
	if (fd < 0 || stash_dst.sa.ss_family != domain) {
		if (fd >= 0)
			close(fd);
		return dead(domain, type, protocol); // fails at connect, never from the node's namespace
	}
	int fl = fcntl(fd, F_GETFL);
	fcntl(fd, F_SETFL, (type & SOCK_NONBLOCK) ? fl | O_NONBLOCK : fl & ~O_NONBLOCK);
	fcntl(fd, F_SETFD, (type & SOCK_CLOEXEC) ? FD_CLOEXEC : 0);
	table_put(fd, &stash_dst);
	return fd;
}

int bind(int fd, const struct sockaddr *sa, socklen_t len)
{
	init();
	if (!table_get(fd, NULL, 0))
		return real_bind(fd, sa, len);
	if (sa && is_wildcard(sa, len))
		return 0;
	errno = EINVAL;
	return -1;
}

int connect(int fd, const struct sockaddr *sa, socklen_t len)
{
	struct dst d;

	init();
	if (!sa || sa->sa_family == AF_UNSPEC || !table_get(fd, &d, 1))
		return real_connect(fd, sa, len);
	if (!same_dst(sa, len, &d)) {
		errno = EPERM;
		return -1;
	}
	if (fcntl(fd, F_GETFL) & O_NONBLOCK) {
		errno = EINPROGRESS;
		return -1;
	}
	struct pollfd p = { .fd = fd, .events = POLLOUT };
	int err = 0;
	socklen_t l = sizeof(err);
	while (poll(&p, 1, -1) < 0 && errno == EINTR)
		;
	if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l) < 0)
		return -1;
	if (err) {
		errno = err;
		return -1;
	}
	return 0;
}
