//! Extraction in a bounded worker process.
//!
//! Parsing untrusted packages runs third-party parsers on attacker-controlled bytes. Each side of a comparison is
//! extracted by a child process (this same binary, hidden `__extract` subcommand) with CPU-time and address-space
//! limits on Unix, a wall-clock deadline, a cap on the bytes it may write back, and its own process group so that a
//! timeout also kills anything it started. A worker that crashes, is killed or misbehaves makes that side
//! *incomplete*; it never hangs the comparison and never turns into "no API" on one side.

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::finding::Consumer;
use crate::model::Surface;

/// Budgets for one worker.
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    /// Wall-clock deadline.
    pub wall: Duration,
    /// CPU seconds (`RLIMIT_CPU`).
    pub cpu_secs: u64,
    /// Address space in bytes (`RLIMIT_AS`).
    pub address_space: u64,
    /// Maximum bytes read from the worker's stdout.
    pub max_output: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Budget {
            wall: Duration::from_secs(120),
            cpu_secs: 60,
            address_space: 4 << 30,
            max_output: 256 << 20,
        }
    }
}

/// What a worker sends back.
#[derive(Debug, Serialize, Deserialize)]
pub enum WorkerReply {
    /// Extracted surfaces, one per consumer kind.
    Ok(Vec<(Consumer, Surface)>),
    /// The input could not be read (a usage error, exit 2).
    InputError(String),
}

/// Why a worker produced no usable reply.
#[derive(Debug, Clone)]
pub struct WorkerFailure(pub String);

/// Run the extraction for `input` in a worker; `args` are passed to `__extract` after the input.
pub fn run(input: &str, args: &[String], budget: Budget) -> Result<WorkerReply, WorkerFailure> {
    let mut all = vec!["__extract".to_string(), "--".to_string(), input.to_string()];
    all.extend_from_slice(args);
    let (status, output, _) = run_raw(&all, budget)?;
    if status != 0 {
        return Err(WorkerFailure(format!(
            "extraction worker failed with exit code {status}"
        )));
    }
    serde_json::from_slice(&output).map_err(|e| WorkerFailure(format!("worker reply was not understood: {e}")))
}

/// Run this binary with `args` under the budget. Returns the exit code, stdout and (bounded) stderr; a worker that
/// is killed by a signal, exceeds its deadline or floods its output is a [`WorkerFailure`].
pub fn run_raw(args: &[String], budget: Budget) -> Result<(i32, Vec<u8>, String), WorkerFailure> {
    let exe = std::env::current_exe().map_err(|e| WorkerFailure(format!("cannot locate own executable: {e}")))?;
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let cpu = budget.cpu_secs;
        let mem = budget.address_space;
        // SAFETY: the closure runs in the forked child before exec and only calls async-signal-safe functions
        // (`setpgid`, `setrlimit`) on plain stack values; it does not allocate or touch shared state.
        unsafe {
            cmd.pre_exec(move || {
                // Any failure aborts the spawn: the worker never runs without its group and limits.
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let cpu_lim = libc::rlimit {
                    rlim_cur: cpu as libc::rlim_t,
                    rlim_max: cpu as libc::rlim_t,
                };
                if libc::setrlimit(libc::RLIMIT_CPU, &cpu_lim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let mem_lim = libc::rlimit {
                    rlim_cur: mem as libc::rlim_t,
                    rlim_max: mem as libc::rlim_t,
                };
                if libc::setrlimit(libc::RLIMIT_AS, &mem_lim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| WorkerFailure(format!("cannot start extraction worker: {e}")))?;
    let pid = child.id();
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| WorkerFailure("worker has no stdout".into()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| WorkerFailure("worker has no stderr".into()))?;
    let err_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stderr).take(64 << 10).read_to_end(&mut buf);
        // Drain the rest so the worker never blocks on a full pipe.
        let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        String::from_utf8_lossy(&buf).into_owned()
    });
    let max = budget.max_output;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let res = (&mut stdout).take(max as u64 + 1).read_to_end(&mut buf);
        let _ = tx.send(res.map(|_| buf));
    });
    let output = match rx.recv_timeout(budget.wall) {
        Ok(Ok(buf)) => buf,
        Ok(Err(e)) => {
            kill_group(pid);
            let _ = child.kill();
            let _ = child.wait();
            return Err(WorkerFailure(format!("reading worker output failed: {e}")));
        }
        Err(_) => {
            kill_group(pid);
            let _ = child.kill();
            let _ = child.wait();
            return Err(WorkerFailure(format!(
                "the analysis worker exceeded the {}s wall-clock budget and was stopped",
                budget.wall.as_secs()
            )));
        }
    };
    if output.len() > max {
        kill_group(pid);
        let _ = child.kill();
        let _ = child.wait();
        return Err(WorkerFailure(format!(
            "the analysis worker wrote more than {max} bytes and was stopped"
        )));
    }
    let status = child
        .wait()
        .map_err(|e| WorkerFailure(format!("waiting for worker failed: {e}")))?;
    let stderr = err_thread.join().unwrap_or_default();
    match status.code() {
        Some(code) if (0..=3).contains(&code) => Ok((code, output, stderr)),
        _ => Err(WorkerFailure(describe_status(&status))),
    }
}

#[cfg(unix)]
fn kill_group(pid: u32) {
    if let Ok(p) = i32::try_from(pid) {
        // SAFETY: sending SIGKILL to the worker's own process group (created with setpgid in the child).
        unsafe {
            libc::kill(-p, libc::SIGKILL);
        }
    }
}

#[cfg(not(unix))]
fn kill_group(_pid: u32) {}

fn describe_status(status: &std::process::ExitStatus) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            let why = match sig {
                libc::SIGXCPU => " (CPU-time budget exceeded)",
                libc::SIGKILL => " (killed)",
                libc::SIGSEGV => " (memory fault, for example a stack overflow)",
                libc::SIGABRT => " (aborted, for example on allocation failure or stack overflow)",
                _ => "",
            };
            return format!("extraction worker terminated by signal {sig}{why}");
        }
    }
    format!("extraction worker failed with {status}")
}
