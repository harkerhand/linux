#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/syscalls.h>
#include <linux/list.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/hide.h>

/* global hidden switch */
int hidden_flag = 1;

static ssize_t hidden_read(struct file *file, char __user *buf, size_t count,
			   loff_t *ppos)
{
	char tmp[8];
	int len = snprintf(tmp, sizeof(tmp), "%d\n", hidden_flag);
	return simple_read_from_buffer(buf, count, ppos, tmp, len);
}

static ssize_t hidden_write(struct file *file, const char __user *buf,
			    size_t count, loff_t *ppos)
{
	char kbuf[8];

	if (count > sizeof(kbuf) - 1)
		return -EINVAL;

	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;

	kbuf[count] = '\0';

	if (kbuf[0] == '0')
		hidden_flag = 0;
	else
		hidden_flag = 1;

	return count;
}

static const struct proc_ops hidden_fops = {
	.proc_read = hidden_read,
	.proc_write = hidden_write,
};

static ssize_t hidden_process_read(struct file *file, char __user *buf,
				   size_t count, loff_t *ppos)
{
	struct task_struct *task;
	char *kbuf;
	size_t len = 0, bufsize = 4096;

	/* 分配临时 buffer */
	kbuf = kzalloc(bufsize, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;

	/* 遍历进程列表 */
	rcu_read_lock();
	for_each_process(task) {
		if (is_hidden(task)) {
			len += scnprintf(kbuf + len, bufsize - len, "%d ",
					 task->pid);
			if (len >= bufsize - 16)
				break;
		}
	}
	rcu_read_unlock();

	/* 返回数据 */
	ssize_t ret = simple_read_from_buffer(buf, count, ppos, kbuf, len);

	kfree(kbuf);
	return ret;
}

static const struct proc_ops hidden_process_fops = {
	.proc_read = hidden_process_read,
};

struct hidden_pid {
	pid_t pid;
	struct list_head list;
};

struct hidden_uid {
	uid_t uid;
	struct list_head list;
};

struct hidden_uid_bin {
	uid_t uid;
	char comm[TASK_COMM_LEN];
	struct list_head list;
};

static LIST_HEAD(pid_hidden_list);
static LIST_HEAD(uid_hidden_list);
static LIST_HEAD(uid_bin_hidden_list);
static DEFINE_MUTEX(hidden_lock);

bool is_hidden(struct task_struct *task)
{
	if (!hidden_flag)
		return false;

	struct hidden_pid *hp;
	struct hidden_uid *hu;
	struct hidden_uid_bin *hub;
	bool hidden = false;
	uid_t t_uid = (uid_t)-1;
	const struct cred *tcred;

	if (!task)
		return false;

	tcred = get_task_cred(task);

	if (tcred) {
		t_uid = tcred->uid.val;
		put_cred(tcred);
	} else {
		/* 无法取得 cred，保守起见不隐藏 */
		return false;
	}

	mutex_lock(&hidden_lock);

	// 按 PID 隐藏
	list_for_each_entry(hp, &pid_hidden_list, list) {
		if (hp->pid == task->pid) {
			hidden = true;
			goto out;
		}
	}

	// 按 UID 隐藏
	list_for_each_entry(hu, &uid_hidden_list, list) {
		if (hu->uid == t_uid) {
			hidden = true;
			goto out;
		}
	}

	// 按 UID + 进程名隐藏
	list_for_each_entry(hub, &uid_bin_hidden_list, list) {
		if (hub->uid == t_uid && strcmp(hub->comm, task->comm) == 0) {
			hidden = true;
			goto out;
		}
	}
out:
	mutex_unlock(&hidden_lock);
	return hidden;
}

int hide_pid(pid_t pid, int on)
{
	struct hidden_pid *node, *tmp;

	mutex_lock(&hidden_lock);

	if (on) {
		// 已经存在就不用再添加
		list_for_each_entry(node, &pid_hidden_list, list) {
			if (node->pid == pid) {
				mutex_unlock(&hidden_lock);
				return 0;
			}
		}

		node = kmalloc(sizeof(*node), GFP_KERNEL);
		if (!node) {
			mutex_unlock(&hidden_lock);
			return -ENOMEM;
		}
		node->pid = pid;
		list_add(&node->list, &pid_hidden_list);
	} else {
		// 取消隐藏：从链表删除
		list_for_each_entry_safe(node, tmp, &pid_hidden_list, list) {
			if (node->pid == pid) {
				list_del(&node->list);
				kfree(node);
				break;
			}
		}
	}

	mutex_unlock(&hidden_lock);
	return 0;
}

int hide_uid(uid_t uid, int on)
{
	struct hidden_uid *node, *tmp;
	mutex_lock(&hidden_lock);
	if (on) {
		list_for_each_entry(node, &uid_hidden_list, list) {
			if (node->uid == uid) {
				mutex_unlock(&hidden_lock);
				return 0;
			}
		}
		node = kmalloc(sizeof(*node), GFP_KERNEL);
		if (!node) {
			mutex_unlock(&hidden_lock);
			return -ENOMEM;
		}
		node->uid = uid;
		list_add(&node->list, &uid_hidden_list);
	} else {
		list_for_each_entry_safe(node, tmp, &uid_hidden_list, list) {
			if (node->uid == uid) {
				list_del(&node->list);
				kfree(node);
				break;
			}
		}
	}
	mutex_unlock(&hidden_lock);
	return 0;
}

int hide_uid_bin(uid_t uid, const char *comm, int on)
{
	struct hidden_uid_bin *node, *tmp;
	mutex_lock(&hidden_lock);

	if (on) {
		list_for_each_entry(node, &uid_bin_hidden_list, list) {
			if (node->uid == uid && strcmp(node->comm, comm) == 0) {
				mutex_unlock(&hidden_lock);
				return 0;
			}
		}

		node = kmalloc(sizeof(*node), GFP_KERNEL);
		if (!node) {
			mutex_unlock(&hidden_lock);
			return -ENOMEM;
		}

		node->uid = uid;
		strncpy(node->comm, comm, TASK_COMM_LEN);
		list_add(&node->list, &uid_bin_hidden_list);

	} else {
		list_for_each_entry_safe(node, tmp, &uid_bin_hidden_list,
					 list) {
			if (node->uid == uid && strcmp(node->comm, comm) == 0) {
				list_del(&node->list);
				kfree(node);
				break;
			}
		}
	}

	mutex_unlock(&hidden_lock);
	return 0;
}

SYSCALL_DEFINE2(hide, pid_t, pid, int, on)
{
	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -EPERM;

	return hide_pid(pid, on);
}
SYSCALL_DEFINE2(hide_user_processes, uid_t, uid, char __user *, binname)
{
	char kname[TASK_COMM_LEN] = { 0 };

	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -EPERM;

	if (binname) {
		if (strncpy_from_user(kname, binname, sizeof(kname)) < 0)
			return -EFAULT;

		return hide_uid_bin(uid, kname, 1);
	}
	return hide_uid(uid, 1);
}

static int __init hide_init(void)
{
	proc_create("hidden", 0666, NULL, &hidden_fops);
	proc_create("hidden_process", 0444, NULL, &hidden_process_fops);
	printk(KERN_INFO "hide module loaded\n");
	return 0;
}

static void __exit hide_exit(void)
{
	remove_proc_entry("hidden", NULL);
	remove_proc_entry("hidden_process", NULL);
	printk(KERN_INFO "hide module unloaded\n");
}

module_init(hide_init);
module_exit(hide_exit);
MODULE_LICENSE("GPL");
