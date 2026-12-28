#define _GNU_SOURCE 1
#undef _FORTIFY_SOURCE
#include <features.h>
#if !defined(__GLIBC__) && __SIZEOF_LONG__ == 8
// musl uses zero-width padding bitfields on LP64. Spell out the
// equivalent layout so translate-c can expose timespec and struct stat.
#define __DEFINED_struct_timespec
struct timespec { long tv_sec, tv_nsec; };
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/nsfs.h>
#include <linux/openat2.h>
#include <poll.h>
#include <pwd.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#ifndef OPEN_TREE_CLONE
#include <linux/mount.h>
#endif
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static inline dev_t thorcon_makedev(unsigned int major_id, unsigned int minor_id) {
    return makedev(major_id, minor_id);
}
#include <seccomp.h>
