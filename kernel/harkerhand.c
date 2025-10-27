// kernel/harkerhand.c
#include <linux/kernel.h>
#include <linux/syscalls.h>

SYSCALL_DEFINE0(harkerhand)
{
	return 2713;
}
