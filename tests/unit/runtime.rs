use super::*;

#[test]
fn words_an_error_as_the_system_does() {
    assert_eq!(Why(Errno::NOENT).to_string(), "No such file or directory (os error 2)");
    assert_eq!(alloc::format!("{:?}", Why(Errno::NOENT)), "No such file or directory (os error 2)");
}

#[test]
fn a_link_that_is_not_there_is_not_a_fault() {
    for down in [Errno::NETDOWN, Errno::NETUNREACH, Errno::HOSTUNREACH, Errno::NODEV, Errno::CONNREFUSED, Errno::DESTADDRREQ] {
        assert!(is_down(down), "{down}");
    }
    #[cfg(target_os = "linux")]
    assert!(is_down(Errno::NOKEY));
    for fault in [Errno::PERM, Errno::INVAL, Errno::MFILE, Errno::NOMEM] {
        assert!(!is_down(fault), "{fault}");
    }
}

#[test]
fn what_caused_a_failure_is_found_through_its_context() {
    use anyhow::Context;
    let down = Err::<(), _>(Why(Errno::HOSTUNREACH)).context("sending to 224.0.0.251:5353").unwrap_err();
    assert!(failed_down(&down));
    let fault = Err::<(), _>(Why(Errno::PERM)).context("sending to 224.0.0.251:5353").unwrap_err();
    assert!(!failed_down(&fault));
    assert!(!failed_down(&anyhow::anyhow!("no error from the system")));
}
