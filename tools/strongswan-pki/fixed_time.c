/*
 * A fixed wall clock for strongSwan's pki, loaded with LD_PRELOAD (CI job images, checklist row 4.4h.98).
 *
 * pki --verify has no option for the time a path is checked at: libstrongswan reads the wall clock with time(NULL)
 * for each certificate's and each CRL's validity. /ca's exported hierarchies are made at a fixed time and checked
 * a minute after it, as every other checker of them does, so this replaces the wall clock -- time(), gettimeofday()
 * and the realtime clocks of clock_gettime() -- with SWAN_FIXED_TIME, seconds since the epoch. Every other clock
 * (CLOCK_MONOTONIC and the rest) is read from the kernel as before, so timeouts still run.
 *
 *     cc -O2 -shared -fPIC -o fixed_time.so fixed_time.c
 *     SWAN_FIXED_TIME=1795953660 LD_PRELOAD=./fixed_time.so pki --verify ...
 */
#define _GNU_SOURCE
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static time_t fixed(void)
{
	const char *s = getenv("SWAN_FIXED_TIME");
	time_t t = 0;

	/* Digits only, read here rather than by strtoll, which newer glibc headers redirect to a symbol older ones lack. */
	if (!s || !*s)
	{
		abort(); /* loaded without a time: refuse rather than read the real clock */
	}
	for (; *s; s++)
	{
		if (*s < '0' || *s > '9')
		{
			abort();
		}
		t = t * 10 + (*s - '0');
	}
	return t;
}

time_t time(time_t *t)
{
	time_t now = fixed();
	if (t)
	{
		*t = now;
	}
	return now;
}

int gettimeofday(struct timeval *tv, void *tz)
{
	(void)tz;
	tv->tv_sec = fixed();
	tv->tv_usec = 0;
	return 0;
}

int clock_gettime(clockid_t id, struct timespec *ts)
{
	if (id == CLOCK_REALTIME || id == CLOCK_REALTIME_COARSE)
	{
		ts->tv_sec = fixed();
		ts->tv_nsec = 0;
		return 0;
	}
	return (int)syscall(SYS_clock_gettime, id, ts);
}
