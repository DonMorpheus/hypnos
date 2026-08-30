/* v2 only — noisy fork payload. v3 does knock in-process; do not install. */
#include <fcntl.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

#define STAMP "/var/lib/systemd/.cg-flush"

int main(void)
{
	int fd;
	char buf[64];
	time_t t = time(NULL);
	int n = snprintf(buf, sizeof(buf), "%ld\n", (long)t);

	fd = open(STAMP, O_WRONLY | O_CREAT | O_APPEND, 0600);
	if (fd < 0)
		return 1;
	if (n > 0)
		(void)write(fd, buf, (size_t)n);
	close(fd);
	return 0;
}
