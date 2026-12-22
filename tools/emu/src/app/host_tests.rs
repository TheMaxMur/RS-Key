// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[test]
fn pnp_recovery_waits_only_for_a_confirmed_removal() {
    let until = || Instant::now() + Duration::from_secs(3);
    let mut samples = [true, false].into_iter();
    wait_for_pnp(until(), || Ok(samples.next().unwrap())).unwrap();
    assert_eq!(samples.len(), 0);
    assert!(wait_for_pnp(until(), || bail!("PnP unavailable")).is_err());
    assert!(wait_for_pnp(Instant::now(), || panic!("expired")).is_err());
    let end = Instant::now() + Duration::from_millis(10);
    assert!(
        wait_for_pnp(end, || {
            sleep(Duration::from_millis(15));
            Ok(false)
        })
        .is_err()
    );
}

#[test]
fn linux_inventory_uses_the_importing_account() {
    for action in ["port", "attach", "detach"] {
        let user = linux_command(false, 3210, &[action]);
        assert_eq!(user.get_program(), "usbip");
        assert!(user.get_args().eq(["--tcp-port=3210", action]));
        let sudo = linux_command(true, 3210, &[action]);
        assert_eq!(sudo.get_program(), "sudo");
        assert!(
            sudo.get_args()
                .eq(["-n", "usbip", "--tcp-port=3210", action])
        );
    }
}

#[test]
fn slow_usb_inventory_keeps_control_free_and_reports_loss() {
    let mut probe = Probe::default();
    let (release, wait) = std::sync::mpsc::channel();
    probe
        .schedule(move || {
            wait.recv_timeout(Duration::from_secs(5))?;
            bail!("reader disappeared")
        })
        .unwrap();
    probe.schedule(|| panic!("overlapping queries")).unwrap();
    release.send(()).unwrap();
    assert_eq!(
        probe.finish().unwrap_err().to_string(),
        "reader disappeared"
    );
    probe.schedule(|| Ok(())).unwrap();
    probe.finish().unwrap();
}

#[cfg(unix)]
fn output(code: i32) -> std::io::Result<std::process::Output> {
    use std::os::unix::process::ExitStatusExt;
    Ok(std::process::Output {
        status: std::process::ExitStatus::from_raw(code << 8),
        stdout: vec![],
        stderr: vec![],
    })
}

#[cfg(unix)]
#[test]
fn temporary_vhci_inventory_failure_does_not_drop_the_owner() {
    let mut replies = [1, 1, 0].into_iter();
    let mut delays = vec![];
    let report = linux_output(
        &["port"],
        || output(replies.next().unwrap()),
        |d| delays.push(d),
    )
    .unwrap();
    assert!(report.status.success());
    assert_eq!(delays.len(), 2);
}

#[cfg(unix)]
#[test]
fn failed_port_queries_are_bounded_and_mutations_are_never_replayed() {
    for args in [&["attach", "-r"][..], &["detach", "-p"], &["version"]] {
        let report = linux_output(args, || output(1), |_| panic!("unexpected retry")).unwrap();
        assert!(!report.status.success());
    }
    let mut elapsed = Duration::ZERO;
    let report = linux_output(&["port"], || output(1), |d| elapsed += d).unwrap();
    assert!(!report.status.success());
    assert!(elapsed > Duration::ZERO && elapsed < Duration::from_secs(2));
    let err = linux_output(
        &["port"],
        || Err(std::io::ErrorKind::NotFound.into()),
        |_| panic!("missing usbip"),
    )
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn observed_ports_follow_the_host_readiness_policy() {
    let card = Usb {
        interfaces: Some(vec!["ccid".into()]),
        ..Usb::default()
    };
    assert!(card.observe_reader(false));
    assert_eq!(card.observed_interfaces(false, false), ["reader"]);
    assert!(card.observed_interfaces(true, true).is_empty());

    let all = Usb::default();
    assert_eq!(all.observed_interfaces(false, false), ["hid", "otp_hid"]);
    assert_eq!(
        all.observed_interfaces(false, true),
        ["hid", "reader", "otp_hid"]
    );
    assert!(all.observed_interfaces(true, false).is_empty());
}
