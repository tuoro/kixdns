//! kxload <addr> <seconds> <threads> <window> <names> <per>: each thread polls `per` sockets without sleeping, every
//! socket keeping `window` queries in flight. Many source ports from few threads, and no thread ever waits to be woken.
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn run(addr: &str, seconds: u64, threads: usize, window: usize, names: u64, per: usize) {
    let run = format!("r{}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() % 1_000_000_007);
    let stop = Arc::new(AtomicBool::new(false));
    let started = Instant::now();
    let workers: Vec<_> = (0..threads)
        .map(|w| {
            let (addr, run, stop) = (addr.to_string(), run.clone(), stop.clone());
            std::thread::spawn(move || {
                let sockets: Vec<UdpSocket> = (0..per)
                    .map(|_| {
                        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
                        socket.connect(&addr).unwrap();
                        socket.set_nonblocking(true).unwrap();
                        socket
                    })
                    .collect();
                let (mut out, mut inp) = (Vec::with_capacity(128), [0u8; 2048]);
                let mut sent_at = vec![vec![started; window]; per];
                let (mut next, mut answered, mut timed_out, mut failed) = (0u64, 0u64, 0u64, 0u64);
                let mut times = Vec::with_capacity(1 << 16);
                let mut send = |k: usize, slot: usize, sent_at: &mut Vec<Vec<Instant>>, next: &mut u64| {
                    let name = if names == 0 { *next } else { *next % names };
                    let second = if names == 0 { format!("{run}w{w}s{k}") } else { format!("hit{}", (w * per + k) % 8) };
                    crate::query(&mut out, slot as u16, &format!("n{name}"), &second);
                    *next += 1;
                    sent_at[k][slot] = Instant::now();
                    let _ = sockets[k].send(&out);
                };
                for k in 0..per {
                    for slot in 0..window {
                        send(k, slot, &mut sent_at, &mut next);
                    }
                }
                let mut checked = Instant::now();
                while !stop.load(Ordering::Relaxed) {
                    for k in 0..per {
                        while let Ok(n) = sockets[k].recv(&mut inp) {
                            if n < 4 {
                                continue;
                            }
                            let slot = u16::from_be_bytes([inp[0], inp[1]]) as usize % window;
                            if inp[3] & 0x0f != 0 {
                                failed += 1;
                            } else {
                                answered += 1;
                                if answered % 16 == 0 {
                                    times.push(sent_at[k][slot].elapsed().as_micros() as u32);
                                }
                            }
                            send(k, slot, &mut sent_at, &mut next);
                        }
                    }
                    if checked.elapsed() >= Duration::from_millis(100) {
                        checked = Instant::now();
                        for k in 0..per {
                            for slot in 0..window {
                                if checked.duration_since(sent_at[k][slot]) >= Duration::from_millis(500) {
                                    timed_out += 1;
                                    send(k, slot, &mut sent_at, &mut next);
                                }
                            }
                        }
                    }
                }
                (answered, timed_out, failed, times)
            })
        })
        .collect();
    std::thread::sleep(Duration::from_secs(seconds));
    stop.store(true, Ordering::Relaxed);
    let (mut answered, mut timed_out, mut failed, mut times) = (0u64, 0u64, 0u64, Vec::new());
    for worker in workers {
        let (a, t, f, mut v) = worker.join().unwrap();
        answered += a;
        timed_out += t;
        failed += f;
        times.append(&mut v);
    }
    times.sort_unstable();
    let at = |p: f64| times.get(((times.len() as f64 * p) as usize).min(times.len().saturating_sub(1))).copied().unwrap_or(0);
    let secs = started.elapsed().as_secs_f64();
    println!("answered={answered} qps={:.0} failed={failed} timed_out={timed_out} p50={}us p99={}us", answered as f64 / secs, at(0.50), at(0.99));
}
