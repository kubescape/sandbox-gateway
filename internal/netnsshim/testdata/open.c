// open/open64 under the shim: a read-only open (no mode argument) and creations (with one).
//
//   open DIR TMPDIR   prints the results (TMPDIR must support O_TMPFILE, as tmpfs does)
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

static int mode_of(int fd)
{
	struct stat st;
	return fd >= 0 && fstat(fd, &st) == 0 ? (int)(st.st_mode & 0777) : -1;
}

int main(int argc, char **argv)
{
	char p[512];
	if (argc != 3)
		return 2;
	umask(0);
	snprintf(p, sizeof(p), "%s/created", argv[1]);
	int c = open(p, O_CREAT | O_WRONLY | O_EXCL, 0640);
	snprintf(p, sizeof(p), "%s/created64", argv[1]);
	int c64 = open64(p, O_CREAT | O_WRONLY | O_EXCL, 0604);
	int tmp = open(argv[2], O_TMPFILE | O_WRONLY, 0600);
	snprintf(p, sizeof(p), "%s/created", argv[1]);
	int r = open(p, O_RDONLY);
	int r64 = open64(p, O_RDONLY | O_CLOEXEC);
	printf("create=%o create64=%o tmpfile=%o read=%d read64=%d\n", mode_of(c), mode_of(c64), mode_of(tmp), r >= 0, r64 >= 0);
	return 0;
}
