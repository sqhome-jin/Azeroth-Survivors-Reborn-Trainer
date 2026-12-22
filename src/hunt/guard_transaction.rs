use std::io;

pub(super) trait GuardTransaction {
    fn check(&mut self) -> io::Result<()>;
    fn write(&mut self) -> io::Result<()>;
    fn seal(&mut self) -> io::Result<()>;
    fn hide(&mut self) -> io::Result<()>;
    fn verify(&mut self) -> io::Result<()>;
    fn isolate(&mut self) -> io::Result<()>;
}

pub(super) fn run(transaction: &mut impl GuardTransaction) -> io::Result<()> {
    let result = transaction
        .check()
        .and_then(|()| transaction.write())
        .and_then(|()| transaction.seal())
        .and_then(|()| transaction.hide())
        .and_then(|()| transaction.verify());
    if let Err(error) = result {
        return match transaction.isolate() {
            Ok(()) => Err(io::Error::other(format!(
                "Guard transaction failed: {error}. The game was paused; quit and restart it."
            ))),
            Err(isolation) => Err(io::Error::other(format!(
                "Guard transaction failed: {error}. Pausing the game failed: {isolation}. Quit the game immediately."
            ))),
        };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        calls: Vec<&'static str>,
        fail: Option<&'static str>,
        isolation_fails: bool,
    }

    impl Fake {
        fn step(&mut self, step: &'static str) -> io::Result<()> {
            self.calls.push(step);
            if self.fail == Some(step) {
                Err(io::Error::other(step))
            } else {
                Ok(())
            }
        }
    }

    impl GuardTransaction for Fake {
        fn check(&mut self) -> io::Result<()> {
            self.step("check")
        }
        fn write(&mut self) -> io::Result<()> {
            self.step("write")
        }
        fn seal(&mut self) -> io::Result<()> {
            self.step("seal")
        }
        fn hide(&mut self) -> io::Result<()> {
            self.step("hide")
        }
        fn verify(&mut self) -> io::Result<()> {
            self.step("verify")
        }
        fn isolate(&mut self) -> io::Result<()> {
            self.calls.push("isolate");
            if self.isolation_fails {
                Err(io::Error::other("isolation failed"))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn guard_transaction_orders_all_steps() {
        let mut fake = Fake {
            calls: Vec::new(),
            fail: None,
            isolation_fails: false,
        };
        run(&mut fake).unwrap();
        assert_eq!(fake.calls, ["check", "write", "seal", "hide", "verify"]);
    }

    #[test]
    fn guard_transaction_isolates_every_failure_without_later_steps() {
        let steps = ["check", "write", "seal", "hide", "verify"];
        for (index, step) in steps.iter().enumerate() {
            let mut fake = Fake {
                calls: Vec::new(),
                fail: Some(step),
                isolation_fails: false,
            };
            let error = run(&mut fake).unwrap_err();
            let mut expected = steps[..=index].to_vec();
            expected.push("isolate");
            assert_eq!(fake.calls, expected);
            assert!(error.to_string().contains("game was paused"));
        }
    }

    #[test]
    fn guard_transaction_reports_isolation_failure() {
        let mut fake = Fake {
            calls: Vec::new(),
            fail: Some("write"),
            isolation_fails: true,
        };
        let error = run(&mut fake).unwrap_err().to_string();
        assert!(error.contains("write"));
        assert!(error.contains("isolation failed"));
        assert!(!error.contains("game was paused"));
    }
}
