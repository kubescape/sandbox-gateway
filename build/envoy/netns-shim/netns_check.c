// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Kubescape Authors
//
// netns-connector-check [socket]: exits 0 when node-agent's connector answers "check" with "ok",
// that is, it would serve this process (its guard is attached and pinned). Otherwise prints the
// reason and exits 1. run-envoy.sh runs it before Envoy starts in netns upstream mode.
//
// netns-connector-check -shim: exits 0 only when the netns shim is loaded into this process, so
// run-envoy.sh can tell that LD_PRELOAD of the shim works (glibc ignores a preload it cannot load).
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	const char *path = argc > 1 ? argv[1] : "/run/kubescape-sandbox-connector/connector.sock";
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	struct timeval tv = { .tv_sec = 2 };
	char reply[64];
	size_t n = 0;
	int fd;

	if (argc > 1 && strcmp(argv[1], "-shim") == 0) {
		if (dlsym(RTLD_DEFAULT, "netns_shim_loaded"))
			return 0;
		fprintf(stderr, "netns-connector-check: the netns shim is not loaded (LD_PRELOAD=%s)\n",
			getenv("LD_PRELOAD") ? getenv("LD_PRELOAD") : "");
		return 1;
	}
	if (strlen(path) >= sizeof(sa.sun_path)) {
		fprintf(stderr, "netns-connector-check: socket path too long\n");
		return 1;
	}
	strcpy(sa.sun_path, path);
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) ||
	    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv))) {
		fprintf(stderr, "netns-connector-check: socket: %s\n", strerror(errno));
		return 1;
	}
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		fprintf(stderr, "netns-connector-check: connect %s: %s\n", path, strerror(errno));
		return 1;
	}
	if (write(fd, "check\n", 6) != 6) {
		fprintf(stderr, "netns-connector-check: write: %s\n", strerror(errno));
		return 1;
	}
	while (n < sizeof(reply) - 1) {
		ssize_t r = read(fd, reply + n, sizeof(reply) - 1 - n);
		if (r <= 0)
			break;
		n += (size_t)r;
		if (memchr(reply, '\n', n))
			break;
	}
	reply[n] = 0;
	close(fd);
	if (strcmp(reply, "ok\n") == 0)
		return 0;
	reply[strcspn(reply, "\n")] = 0;
	fprintf(stderr, "netns-connector-check: the connector answered \"%s\"\n", reply);
	return 1;
}
