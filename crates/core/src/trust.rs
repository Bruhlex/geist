//! Trusting the CA on this machine: the macOS login keychain, through `security`.
//!
//! The commands go through a [`Runner`] so tests can see what would be run without running
//! it. Nothing in the tests uses [`SystemRunner`]. [`crate::sysproxy`] runs `networksetup`
//! through the same trait.

use std::fmt;
use std::io;
use std::path::Path;

use crate::ca::Ca;

/// Runs a program and reports its exit code.
pub trait Runner {
    fn run(&mut self, program: &str, args: &[String]) -> io::Result<i32>;

    /// Runs a program that only reports and changes nothing, and returns its exit code
    /// with what it printed on stdout. A runner that was not made for this says so.
    fn output(&mut self, program: &str, args: &[String]) -> io::Result<(i32, String)> {
        let _ = args;
        Err(io::Error::new(io::ErrorKind::Unsupported, format!("this runner cannot read the output of `{program}`")))
    }
}

/// The real thing: `std::process::Command`, with the terminal attached so `security` can
/// ask the user to confirm.
pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(&mut self, program: &str, args: &[String]) -> io::Result<i32> {
        let status = std::process::Command::new(program).args(args).status()?;
        // No code means it was killed by a signal.
        Ok(status.code().unwrap_or(-1))
    }

    fn output(&mut self, program: &str, args: &[String]) -> io::Result<(i32, String)> {
        let out = std::process::Command::new(program).args(args).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::inherit()).output()?;
        Ok((out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned()))
    }
}

/// A program and its arguments, printable as one would type it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub program: String,
    pub args: Vec<String>,
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.program)?;
        for arg in &self.args {
            let plain = !arg.is_empty() && arg.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:=+,@%".contains(c));
            if plain {
                write!(f, " {arg}")?;
            } else {
                write!(f, " '{}'", arg.replace('\'', r"'\''"))?;
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn login_keychain() -> io::Result<String> {
    let home = std::env::var("HOME").map_err(|_| io::Error::other("HOME is not set: cannot find the login keychain"))?;
    Ok(format!("{home}/Library/Keychains/login.keychain-db"))
}

#[cfg(not(target_os = "macos"))]
fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "trusting the CA is unsupported on this platform")
}

/// What [`install`] runs: adds the certificate at `cert_path` to the login keychain as a
/// trusted root. macOS asks the user to confirm.
pub fn install_command(cert_path: &Path) -> io::Result<Command> {
    #[cfg(target_os = "macos")]
    {
        let cert = cert_path.to_str().ok_or_else(|| io::Error::other("the certificate path is not valid UTF-8"))?;
        Ok(Command {
            program: "security".to_string(),
            args: ["add-trusted-cert", "-r", "trustRoot", "-k", &login_keychain()?, cert].map(String::from).to_vec(),
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = cert_path;
        Err(unsupported())
    }
}

/// What [`uninstall`] runs: removes the certificate with this CA's common name from the
/// login keychain.
pub fn uninstall_command(ca: &Ca) -> io::Result<Command> {
    #[cfg(target_os = "macos")]
    {
        Ok(Command {
            program: "security".to_string(),
            args: ["delete-certificate", "-c", ca.common_name(), &login_keychain()?].map(String::from).to_vec(),
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = ca;
        Err(unsupported())
    }
}

fn run(cmd: &Command, runner: &mut dyn Runner) -> io::Result<()> {
    match runner.run(&cmd.program, &cmd.args)? {
        0 => Ok(()),
        code => Err(io::Error::other(format!("`{cmd}` failed with exit code {code}"))),
    }
}

/// Makes this machine trust the CA whose certificate is at `cert_path`.
pub fn install(_ca: &Ca, cert_path: &Path, runner: &mut dyn Runner) -> io::Result<()> {
    run(&install_command(cert_path)?, runner)
}

/// Undoes [`install`].
pub fn uninstall(ca: &Ca, runner: &mut dyn Runner) -> io::Result<()> {
    run(&uninstall_command(ca)?, runner)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records what it is asked to run and runs nothing.
    struct Fake {
        calls: Vec<(String, Vec<String>)>,
        exit: i32,
    }

    impl Runner for Fake {
        fn run(&mut self, program: &str, args: &[String]) -> io::Result<i32> {
            self.calls.push((program.to_string(), args.to_vec()));
            Ok(self.exit)
        }
    }

    fn ca() -> (tempfile::TempDir, Ca) {
        let tmp = tempfile::tempdir().unwrap();
        let ca = Ca::load_or_create(tmp.path()).unwrap();
        (tmp, ca)
    }

    fn keychain() -> String {
        format!("{}/Library/Keychains/login.keychain-db", std::env::var("HOME").unwrap())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn install_runs_the_documented_security_command() {
        let (tmp, ca) = ca();
        let cert = tmp.path().join("ca.pem");
        let mut fake = Fake { calls: vec![], exit: 0 };
        install(&ca, &cert, &mut fake).unwrap();
        assert_eq!(fake.calls.len(), 1);
        assert_eq!(fake.calls[0].0, "security");
        assert_eq!(
            fake.calls[0].1,
            vec!["add-trusted-cert", "-r", "trustRoot", "-k", &keychain(), cert.to_str().unwrap()]
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn uninstall_runs_the_documented_security_command() {
        let (_tmp, ca) = ca();
        let mut fake = Fake { calls: vec![], exit: 0 };
        uninstall(&ca, &mut fake).unwrap();
        assert_eq!(fake.calls.len(), 1);
        assert_eq!(fake.calls[0].0, "security");
        assert_eq!(fake.calls[0].1, vec!["delete-certificate", "-c", ca.common_name(), &keychain()]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn nonzero_exit_is_an_error() {
        let (tmp, ca) = ca();
        let mut fake = Fake { calls: vec![], exit: 1 };
        let err = install(&ca, &tmp.path().join("ca.pem"), &mut fake).unwrap_err();
        assert!(err.to_string().contains('1'), "{err}");
        let err = uninstall(&ca, &mut fake).unwrap_err();
        assert!(err.to_string().contains('1'), "{err}");
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn other_platforms_run_nothing() {
        let (tmp, ca) = ca();
        let mut fake = Fake { calls: vec![], exit: 0 };
        let err = install(&ca, &tmp.path().join("ca.pem"), &mut fake).unwrap_err();
        assert!(err.to_string().contains("unsupported on this platform"));
        assert!(uninstall(&ca, &mut fake).is_err());
        assert!(fake.calls.is_empty());
    }

    #[test]
    fn display_quotes_arguments_with_spaces() {
        let cmd = Command { program: "security".into(), args: vec!["-c".into(), "Geist CA (mac)".into()] };
        assert_eq!(cmd.to_string(), "security -c 'Geist CA (mac)'");
    }
}
