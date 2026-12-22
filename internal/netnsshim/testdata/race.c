// Race test: the shim built into this program (for ThreadSanitizer, which needs the whole program
// instrumented), with threads handing off sockets while others connect plain sockets.
//
//   race KEY DST THREADS ROUNDS   prints "ok" and exits 0 when every handoff and plain connect worked
#include "../../../build/envoy/netns-shim/netns_shim.c"

#include <stdatomic.h>

static const char *rkey, *rdst;
static int rounds;
static atomic_int failures;

static socklen_t to_sa(const char *s, struct sockaddr_in *a)
{
	char host[64];
	const char *colon = strrchr(s, ':');
	snprintf(host, sizeof(host), "%.*s", (int)(colon - s), s);
	memset(a, 0, sizeof(*a));
	a->sin_family = AF_INET;
	a->sin_port = htons(atoi(colon + 1));
	inet_pton(AF_INET, host, &a->sin_addr);
	return sizeof(*a);
}

static void *handoff(void *arg)
{
	char path[256];
	struct sockaddr_in a, any = { .sin_family = AF_INET };
	socklen_t l = to_sa(rdst, &a);
	(void)arg;
	snprintf(path, sizeof(path), "%s/%s", getenv("NETNS_SHIM_PREFIX"), rkey);
	for (int i = 0; i < rounds; i++) {
		int own = open("/proc/thread-self/ns/net", O_RDONLY);
		int ns = open(path, O_RDONLY);
		if (setns(ns, CLONE_NEWNET) != 0) {
			atomic_fetch_add(&failures, 1);
			close(ns);
			close(own);
			continue;
		}
		int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (bind(fd, (struct sockaddr *)&any, sizeof(any)) != 0 || setns(own, CLONE_NEWNET) != 0 ||
		    (connect(fd, (struct sockaddr *)&a, l) != 0 && errno != EINPROGRESS))
			atomic_fetch_add(&failures, 1);
		close(fd);
		close(ns);
		close(own);
	}
	return NULL;
}

static void *plain(void *arg)
{
	struct sockaddr_in a;
	socklen_t l = to_sa(rdst, &a);
	(void)arg;
	for (int i = 0; i < rounds; i++) {
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		if (connect(fd, (struct sockaddr *)&a, l) != 0)
			atomic_fetch_add(&failures, 1);
		close(fd);
	}
	return NULL;
}

int main(int argc, char **argv)
{
	if (argc != 5)
		return 2;
	rkey = argv[1];
	rdst = argv[2];
	int n = atoi(argv[3]);
	rounds = atoi(argv[4]);
	pthread_t t[64];
	if (n > 32)
		n = 32;
	for (int i = 0; i < n; i++) {
		pthread_create(&t[2 * i], NULL, handoff, NULL);
		pthread_create(&t[2 * i + 1], NULL, plain, NULL);
	}
	for (int i = 0; i < 2 * n; i++)
		pthread_join(t[i], NULL);
	printf(atomic_load(&failures) ? "failures=%d\n" : "ok\n", atomic_load(&failures));
	return 0;
}
