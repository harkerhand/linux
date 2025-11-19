#ifndef _LINUX_HIDE_H
#define _LINUX_HIDE_H

#include <linux/types.h>

bool is_hidden(struct task_struct *task);

int hide_pid(pid_t pid, int on);

int hide_uid(uid_t uid, int on);

int hide_uid_bin(uid_t uid, const char *comm, int on);

#endif
