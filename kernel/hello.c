// kernel/hello.c
#include <linux/kernel.h>
#include <linux/syscalls.h>
SYSCALL_DEFINE0(hello_world)
{
	printk(KERN_INFO "Hello, world from kernel!\n");
	return 0;
}