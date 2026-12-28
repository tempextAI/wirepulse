//! Child processes that do not outlive the check that started them.

use std::{
    env, io,
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    process::{Child, Command},
};

const EXIT_GRACE: Duration = Duration::from_millis(500);
#[cfg(unix)]
const EXIT_POLL: Duration = Duration::from_millis(10);

/// A child in its own process group. Dropping it stops the whole group.
pub struct Contained {
    #[cfg(unix)]
    group: Option<rustix::process::Pid>,
    #[cfg(windows)]
    pid: Option<u32>,
    pub child: Child,
}

impl Contained {
    pub fn start(command: &mut Command) -> io::Result<Self> {
        command.kill_on_drop(true);
        #[cfg(unix)]
        command.process_group(0);
        let child = command.spawn()?;
        #[cfg(windows)]
        let pid = child.id();
        Ok(Self {
            #[cfg(unix)]
            group: child
                .id()
                .and_then(|id| i32::try_from(id).ok())
                .and_then(rustix::process::Pid::from_raw),
            #[cfg(windows)]
            pid,
            child,
        })
    }

    /// Wait for the leader to exit. On Unix it stays unreaped, so its ID and
    /// group ID cannot be reused before the group is stopped.
    pub async fn exited(&mut self) {
        #[cfg(unix)]
        if let Some(leader) = self.group {
            use rustix::process::{WaitId, WaitIdOptions, waitid};
            let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
            const MAX_EXITED_POLLS: usize = 60_000;
            for _ in 0..MAX_EXITED_POLLS {
                match waitid(WaitId::Pid(leader), options) {
                    Ok(None) | Err(rustix::io::Errno::INTR) => {
                        tokio::time::sleep(EXIT_POLL).await;
                    }
                    Ok(Some(_)) | Err(_) => break,
                }
            }
        }
        #[cfg(not(unix))]
        {
            const MAX_EXITED_POLLS: usize = 60_000;
            for _ in 0..MAX_EXITED_POLLS {
                match self.child.try_wait() {
                    Ok(None) => tokio::time::sleep(Duration::from_millis(10)).await,
                    Ok(Some(_)) | Err(_) => break,
                }
            }
        }
    }

    /// Ask the group to stop, force whatever is left, then collect the leader.
    pub async fn finish(mut self) -> Option<ExitStatus> {
        drop(self.child.stdin.take());
        #[cfg(unix)]
        self.signal(rustix::process::Signal::TERM);
        let _timed: std::result::Result<(), tokio::time::error::Elapsed> =
            tokio::time::timeout(EXIT_GRACE, self.exited()).await;
        #[cfg(unix)]
        {
            self.signal(rustix::process::Signal::KILL);
            self.group = None;
        }
        #[cfg(windows)]
        {
            if let Some(id) = self.pid.take() {
                let _join: std::result::Result<(), tokio::task::JoinError> =
                    tokio::task::spawn_blocking(move || stop_windows_tree(id)).await;
            }
        }
        let _kill: io::Result<()> = self.child.start_kill();
        self.child.wait().await.ok()
    }

    #[cfg(unix)]
    fn signal(&self, signal: rustix::process::Signal) {
        if let Some(group) = self.group
            && let Err(err) = rustix::process::kill_process_group(group, signal)
            && err != rustix::io::Errno::SRCH
        {
            let _ignored: rustix::io::Errno = err;
        }
    }
}

#[cfg(windows)]
fn stop_windows_tree(id: u32) {
    let _status: io::Result<ExitStatus> = std::process::Command::new("taskkill")
        .args(["/PID", &id.to_string(), "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(any(unix, windows))]
impl Drop for Contained {
    fn drop(&mut self) {
        #[cfg(unix)]
        self.signal(rustix::process::Signal::KILL);
        #[cfg(windows)]
        if let Some(id) = self.pid.take() {
            let _spawn: io::Result<std::process::Child> = std::process::Command::new("taskkill")
                .args(["/PID", &id.to_string(), "/T", "/F"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
    }
}

/// A command with piped output. `neutral` runs it outside the current folder,
/// so project settings cannot affect the check.
pub fn command(program: &Path, args: &[&str], neutral: bool) -> Command {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if neutral {
        let dir = env::temp_dir();
        if dir.is_absolute() && dir.is_dir() {
            command.current_dir(dir);
        } else {
            #[cfg(unix)]
            command.current_dir(Path::new("/"));
        }
    }
    command
}

/// Find an executable binary by bare filename on `PATH` without running it.
pub fn find_on_path(binary: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    find_in_path_list(binary, env::split_paths(&path_var))
}

fn find_in_path_list<I: IntoIterator<Item = PathBuf>>(binary: &str, dirs: I) -> Option<PathBuf> {
    if binary.is_empty() || binary.contains('/') || binary.contains('\\') || binary.contains('\0') {
        return None;
    }
    #[cfg(windows)]
    let candidates: Vec<String> = {
        let lower = binary.to_ascii_lowercase();
        if lower.ends_with(".exe") || lower.ends_with(".cmd") || lower.ends_with(".bat") {
            vec![binary.to_owned()]
        } else {
            vec![
                format!("{binary}.exe"),
                format!("{binary}.cmd"),
                format!("{binary}.bat"),
                binary.to_owned(),
            ]
        }
    };
    #[cfg(not(windows))]
    let candidates = [binary];

    for dir in dirs {
        if !dir.is_absolute() {
            continue;
        }
        for name in &candidates {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Run a read-only subprocess inside a contained process group with strict
/// timeout and bounded stdout capture.
pub async fn run_bounded_readonly(
    program: &Path,
    args: &[&str],
    timeout: Duration,
    max_stdout_bytes: usize,
    neutral: bool,
) -> Result<(bool, String), String> {
    let mut cmd = command(program, args, neutral);
    let mut running = Contained::start(&mut cmd)
        .map_err(|err| format!("Failed to start {}: {err}", program.display()))?;
    let mut stdout = running
        .child
        .stdout
        .take()
        .ok_or_else(|| "Missing piped stdout".to_owned())?;
    let cap = u64::try_from(max_stdout_bytes).unwrap_or(u64::MAX);
    let read_fut = async {
        let mut buf = Vec::with_capacity(max_stdout_bytes.min(16 * 1024));
        let mut limited = (&mut stdout).take(cap);
        limited.read_to_end(&mut buf).await?;
        Ok::<Vec<u8>, io::Error>(buf)
    };
    let out = tokio::time::timeout(timeout, read_fut).await;
    let status = running.finish().await;
    match out {
        Ok(Ok(bytes)) => {
            let ok = status.is_some_and(|s| s.success());
            Ok((ok, String::from_utf8_lossy(&bytes).into_owned()))
        }
        Ok(Err(err)) => Err(format!("Failed reading subprocess output: {err}")),
        Err(_) => Err("Subprocess timed out".to_owned()),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    async fn all_ended(file: &Path, expected: usize) -> Result<(), String> {
        let listed = std::fs::read_to_string(file).map_err(|e| e.to_string())?;
        let ids: Vec<i32> = listed
            .split_whitespace()
            .map(str::parse)
            .collect::<std::result::Result<_, _>>()
            .map_err(|_| "bad process ID".to_owned())?;
        assert_eq!(ids.len(), expected, "{listed}");
        for _ in 0..50 {
            let running = ids
                .iter()
                .filter_map(|id| rustix::process::Pid::from_raw(*id))
                .any(|pid| rustix::process::test_kill_process(pid).is_ok());
            if !running {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Err("a process outlived its check".into())
    }

    async fn started(file: &Path) -> Result<(), String> {
        for _ in 0..100 {
            if std::fs::read_to_string(file).is_ok_and(|text| text.ends_with('\n')) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Err("the script did not start".into())
    }

    const STUBBORN_HELPER: &str =
        "(trap '' TERM; sleep 60) & echo $$ $! > \"$0\"; trap 'exit 0' TERM; wait";

    #[tokio::test]
    async fn finish_stops_a_helper_that_outlives_a_polite_leader() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let file = dir.path().join("pids");
        let path = file.to_str().ok_or("temp path is not UTF-8")?;
        let running = Contained::start(&mut command(
            Path::new("/bin/sh"),
            &["-c", STUBBORN_HELPER, path],
            true,
        ))
        .map_err(|e| e.to_string())?;
        started(&file).await?;
        running.finish().await;
        all_ended(&file, 2).await
    }

    #[tokio::test]
    async fn dropping_a_check_stops_the_whole_group() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let file = dir.path().join("pids");
        let path = file.to_str().ok_or("temp path is not UTF-8")?.to_owned();
        let task = tokio::spawn(async move {
            let mut running = Contained::start(&mut command(
                Path::new("/bin/sh"),
                &["-c", STUBBORN_HELPER, &path],
                true,
            ))?;
            running.exited().await;
            Ok::<_, io::Error>(())
        });
        started(&file).await?;
        task.abort();
        assert!(task.await.is_err_and(|err| err.is_cancelled()));
        all_ended(&file, 2).await
    }

    #[tokio::test]
    async fn run_bounded_readonly_enforces_byte_cap_and_timeout() -> Result<(), String> {
        let (ok, text) = run_bounded_readonly(
            Path::new("/bin/sh"),
            &["-c", "printf '0123456789abcdef'"],
            Duration::from_secs(2),
            8,
            true,
        )
        .await?;
        assert!(ok);
        assert_eq!(text, "01234567");
        let timed = run_bounded_readonly(
            Path::new("/bin/sh"),
            &["-c", "sleep 5"],
            Duration::from_millis(80),
            64,
            true,
        )
        .await;
        assert!(timed.is_err());
        assert!(find_in_path_list("../sh", [PathBuf::from("/bin")]).is_none());
        assert!(find_in_path_list("sh", [PathBuf::from("relative")]).is_none());
        assert!(find_on_path("sh").is_some());
        assert!(find_on_path("../sh").is_none());
        Ok(())
    }
}
