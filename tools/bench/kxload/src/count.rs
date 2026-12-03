//! kxload count <pid> <seconds>: counts the system calls of every thread of a process (ptrace), by number.
//! Threads started after attaching are not counted. The process runs slower while counted; the counts hold.
use std::collections::HashMap;
use std::time::{Duration, Instant};

const NAMES: &[(u64, &str)] = &[
    (20, "epoll_create1"), (21, "epoll_ctl"), (22, "epoll_pwait"), (441, "epoll_pwait2"), (29, "ioctl"), (56, "openat"), (57, "close"),
    (63, "read"), (64, "write"), (66, "writev"), (73, "ppoll"), (98, "futex"), (101, "nanosleep"), (113, "clock_gettime"),
    (115, "clock_nanosleep"), (124, "sched_yield"), (198, "socket"), (200, "bind"), (203, "connect"), (204, "getsockname"),
    (206, "sendto"), (207, "recvfrom"), (208, "setsockopt"), (209, "getsockopt"), (211, "sendmsg"), (212, "recvmsg"),
    (214, "brk"), (215, "munmap"), (222, "mmap"), (226, "mprotect"), (233, "madvise"), (243, "recvmmsg"), (269, "sendmmsg"),
    (278, "getrandom"), (19, "eventfd2"), (85, "timerfd_create"), (86, "timerfd_settime"),
];

extern "C" fn nothing(_: libc::c_int) {}

pub fn run(pid: i32, seconds: u64) {
    let tids: Vec<i32> = std::fs::read_dir(format!("/proc/{pid}/task"))
        .expect("read the process's threads")
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    unsafe {
        // an alarm with no SA_RESTART gets waitpid out of a process gone idle
        let mut act: libc::sigaction = std::mem::zeroed();
        act.sa_sigaction = nothing as usize;
        libc::sigaction(libc::SIGALRM, &act, std::ptr::null_mut());
        for &tid in &tids {
            if libc::ptrace(libc::PTRACE_SEIZE, tid, 0, libc::PTRACE_O_TRACESYSGOOD) != 0 {
                eprintln!("cannot attach to {tid}: {}", std::io::Error::last_os_error());
                std::process::exit(1);
            }
            libc::ptrace(libc::PTRACE_INTERRUPT, tid, 0, 0);
            let mut status = 0;
            libc::waitpid(tid, &mut status, libc::__WALL);
            libc::ptrace(libc::PTRACE_SYSCALL, tid, 0, 0);
        }
        let mut entering: HashMap<i32, bool> = HashMap::new();
        let mut counts: HashMap<(u64, u64, i32), u64> = HashMap::new();
        let until = Instant::now() + Duration::from_secs(seconds);
        libc::alarm(seconds as u32 + 1);
        while Instant::now() < until {
            let mut status = 0;
            let tid = libc::waitpid(-1, &mut status, libc::__WALL);
            if tid <= 0 {
                break;
            }
            if !libc::WIFSTOPPED(status) {
                continue;
            }
            let sig = libc::WSTOPSIG(status);
            let mut pass = 0;
            if sig == libc::SIGTRAP | 0x80 {
                let enter = entering.entry(tid).or_insert(true);
                if *enter {
                    let mut regs = [0u64; 34];
                    let mut iov = libc::iovec { iov_base: regs.as_mut_ptr().cast(), iov_len: std::mem::size_of_val(&regs) };
                    if libc::ptrace(libc::PTRACE_GETREGSET, tid, 1 /* NT_PRSTATUS */, &mut iov) == 0 {
                        let fd = if matches!(regs[8], 22 | 64 | 206 | 211 | 243 | 269) { regs[0] } else { 0 };
                        *counts.entry((regs[8], fd, tid)).or_default() += 1;
                    }
                }
                *enter = !*enter;
            } else if status >> 16 == 0 {
                pass = sig;
            }
            libc::ptrace(libc::PTRACE_SYSCALL, tid, 0, pass);
        }
        let mut all: Vec<_> = counts.into_iter().collect();
        all.sort_by_key(|&(_, n)| std::cmp::Reverse(n));
        let total: u64 = all.iter().map(|&(_, n)| n).sum();
        println!("threads={} syscalls={total}", tids.len());
        for ((nr, fd, tid), n) in all.iter().take(16) {
            let name = NAMES.iter().find(|(k, _)| k == nr).map_or("?", |(_, v)| v);
            let link = std::fs::read_link(format!("/proc/{pid}/fd/{fd}")).map(|l| l.display().to_string()).unwrap_or_default();
            let comm = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/comm")).unwrap_or_default();
            println!("{n:>9} {name}({nr})@fd{fd}:{link}@{}", comm.trim());
        }
    }
    // leaving detaches every thread, which runs on
}
