//! The terminal while a full-screen page has it: raw mode, the alternate screen,
//! the mouse captured. `hanzo console` and the `hanzo up` dashboard both take it
//! the same way, so both give it back the same way.

use anyhow::Result;
use crossterm::cursor::Show;
use crossterm::event::{DisableMouseCapture, EnableMouseCapture};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use std::io::{self, IsTerminal, Write};
use std::panic::PanicHookInfo;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::thread::{self, ThreadId};

/// Holds the terminal. Dropping it gives raw mode, the main screen, the cursor and
/// the mouse back on every way out, a `?` included; a panic of the thread that
/// holds it gives them back before its message prints, so the message is
/// readable. A panic of any other thread (a task beside the loop) leaves the
/// terminal as it is: the loop is still drawing on it, and learns of the panic
/// through `panicked`.
pub struct Raw {
    output_tty: bool,
}

static HELD: AtomicBool = AtomicBool::new(false);
static HOOK: Once = Once::new();
/// The thread that took the terminal.
static OWNER: Mutex<Option<ThreadId>> = Mutex::new(None);
/// What the last panic of another thread said, until the loop takes it.
static ASIDE: Mutex<Option<String>> = Mutex::new(None);

/// What a panic does about the terminal.
#[derive(Debug, PartialEq, Eq)]
enum Hook {
    /// Not held: print as usual.
    Plain,
    /// The holder panicked: give the terminal back, then print.
    Leave,
    /// Another thread panicked: keep the terminal, keep the message.
    Aside,
}

fn hook_for(held: bool, owner: Option<ThreadId>, here: ThreadId) -> Hook {
    match (held, owner) {
        (false, _) => Hook::Plain,
        (true, Some(o)) if o != here => Hook::Aside,
        (true, _) => Hook::Leave,
    }
}

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn said(info: &PanicHookInfo) -> String {
    let payload = info.payload();
    let why = payload
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "no message".to_string());
    format!("a background task panicked: {why}")
}

/// What a thread beside the loop panicked with, once.
pub fn panicked() -> Option<String> {
    locked(&ASIDE).take()
}

/// Set when the process is asked to end (SIGTERM or SIGHUP). The loop that holds
/// the terminal reads it and leaves, so the terminal is given back and not left
/// in raw mode on the alternate screen.
#[cfg(unix)]
pub fn ended() -> Arc<AtomicBool> {
    use tokio::signal::unix::SignalKind;
    watch(&[SignalKind::terminate(), SignalKind::hangup()])
}

/// A flag that is set when any of `kinds` arrives.
#[cfg(unix)]
fn watch(kinds: &[tokio::signal::unix::SignalKind]) -> Arc<AtomicBool> {
    use tokio::signal::unix::signal;
    let flag = Arc::new(AtomicBool::new(false));
    for &kind in kinds {
        if let Ok(mut s) = signal(kind) {
            let flag = flag.clone();
            tokio::spawn(async move {
                while s.recv().await.is_some() {
                    flag.store(true, Ordering::SeqCst);
                }
            });
        }
    }
    flag
}

#[cfg(not(unix))]
pub fn ended() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

/// Alternate screen and mouse capture, written before the first frame is drawn.
pub fn enter(out: &mut impl Write) -> io::Result<()> {
    execute!(out, EnterAlternateScreen, EnableMouseCapture)
}

/// Everything `enter` and raw mode took, given back.
pub fn leave(out: &mut impl Write) -> io::Result<()> {
    execute!(out, DisableMouseCapture, LeaveAlternateScreen, Show)?;
    disable_raw_mode()
}

impl Raw {
    /// A closed PTY can signal EOF without SIGHUP (for example in a detached
    /// session). Preserve support for output redirected from the start.
    pub fn disconnected(&self) -> bool {
        self.output_tty && !io::stdout().is_terminal()
    }

    pub fn take() -> Result<Raw> {
        enable_raw_mode()?;
        let raw = Raw {
            output_tty: io::stdout().is_terminal(),
        };
        enter(&mut io::stdout())?;
        *locked(&OWNER) = Some(thread::current().id());
        HOOK.call_once(|| {
            let prior = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                let owner = *locked(&OWNER);
                match hook_for(HELD.load(Ordering::SeqCst), owner, thread::current().id()) {
                    Hook::Plain => prior(info),
                    Hook::Leave => {
                        let _ = leave(&mut io::stdout());
                        prior(info);
                    }
                    Hook::Aside => *locked(&ASIDE) = Some(said(info)),
                }
            }));
        });
        HELD.store(true, Ordering::SeqCst);
        Ok(raw)
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        HELD.store(false, Ordering::SeqCst);
        let _ = leave(&mut io::stdout());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_terminal_is_taken_before_the_first_frame_and_given_back() {
        let mut out = Vec::new();
        enter(&mut out).unwrap();
        let entered = String::from_utf8_lossy(&out).to_string();
        assert!(
            entered.contains("\x1b[?1049h"),
            "alternate screen: {entered:?}"
        );
        assert!(
            entered.contains("\x1b[?1000h"),
            "mouse capture: {entered:?}"
        );

        let mut out = Vec::new();
        leave(&mut out).unwrap();
        let left = String::from_utf8_lossy(&out).to_string();
        assert!(left.contains("\x1b[?1000l"), "mouse released: {left:?}");
        assert!(left.contains("\x1b[?1049l"), "main screen back: {left:?}");
        assert!(left.contains("\x1b[?25h"), "cursor shown: {left:?}");
    }

    #[test]
    fn only_a_panic_of_the_holder_gives_the_terminal_back() {
        let here = thread::current().id();
        let other = thread::spawn(|| thread::current().id()).join().unwrap();
        assert_eq!(hook_for(false, Some(here), here), Hook::Plain);
        assert_eq!(hook_for(false, Some(here), other), Hook::Plain);
        assert_eq!(hook_for(true, Some(here), here), Hook::Leave);
        assert_eq!(hook_for(true, Some(here), other), Hook::Aside);
        assert_eq!(hook_for(true, None, other), Hook::Leave, "no holder known");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_signal_that_arrives_sets_the_flag_the_loop_reads() {
        use tokio::signal::unix::SignalKind;
        // A signal nothing else in the process handles: the others are shared
        // by every test that runs a child.
        let ended = watch(&[SignalKind::user_defined1(), SignalKind::user_defined2()]);
        assert!(!ended.load(Ordering::SeqCst));
        let pid = std::process::id().to_string();
        for sig in ["-USR1", "-USR2"] {
            ended.store(false, Ordering::SeqCst);
            let status = std::process::Command::new("kill")
                .args([sig, &pid])
                .status()
                .unwrap();
            assert!(status.success());
            for _ in 0..100 {
                if ended.load(Ordering::SeqCst) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            assert!(ended.load(Ordering::SeqCst), "{sig}");
        }
    }
}
