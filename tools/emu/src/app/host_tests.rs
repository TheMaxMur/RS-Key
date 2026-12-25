// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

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

#[test]
fn pnp_snapshot_follows_only_the_imported_parent() {
    let xml = br#"<PnpUtil>
    <Device InstanceId="usb\key"><ClassName>USB</ClassName><Status>Started</Status></Device>
    <Device InstanceId="USB\VID_1209&amp;PID_F1D2&amp;MI_00\a"><Parent>USB\KEY</Parent><Status>Started</Status></Device>
    <Device InstanceId="USB\VID_1209&amp;PID_F1D2&amp;MI_01\b"><Parent>USB\KEY</Parent><Status>Started</Status></Device>
    <Device InstanceId="HID\A"><Parent>USB\VID_1209&amp;PID_F1D2&amp;MI_00\a</Parent><Status>Started</Status></Device>
    <Device InstanceId="HID\B"><Parent>USB\VID_1209&amp;PID_F1D2&amp;MI_01\b</Parent><Status>Started</Status></Device>
    <Device InstanceId="HID\C"><Parent>USB\OTHER</Parent><Status>Started</Status></Device>
    </PnpUtil>"#;
    let mut nodes = pnp::parse(xml).unwrap();
    assert_eq!(nodes[0].class, "USB");
    let usb = Usb {
        interfaces: Some(vec!["otp".into(), "fido".into()]),
        ..Usb::default()
    };
    let lookup = |v: &[pnp::Node]| pnp::ports(v, r"USB\KEY", &usb);
    let ports = lookup(&nodes).unwrap().unwrap();
    assert!(ports.otp.unwrap().contains("hid#a#"));
    assert!(ports.hid.unwrap().contains("hid#b#"));
    assert!(lookup(&nodes[..4]).unwrap().is_none());
    nodes.push(pnp::parse(xml).unwrap().remove(3));
    assert!(lookup(&nodes).is_err());
    assert!(pnp::parse(b"<PnpUtil/>").is_err());
    assert!(pnp::parse(&xml[..120]).is_err());
}

#[cfg(target_os = "macos")]
#[test]
fn cli_install_never_replaces_or_unlinks_other_commands() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("bin/cfbk-emu");
    preferences::install(&dest, false).unwrap();
    assert!(preferences::installed(&dest));
    preferences::install(&dest, true).unwrap();
    std::fs::write(&dest, b"other").unwrap();
    for remove in [false, true] {
        assert!(preferences::install(&dest, remove).is_err());
    }
    assert_eq!(std::fs::read(&dest).unwrap(), b"other");
    std::fs::remove_file(&dest).unwrap();
    std::os::unix::fs::symlink("/missing/another/installation", &dest).unwrap();
    assert!(preferences::install(&dest, false).is_err());
    assert!(preferences::install(&dest, true).is_err());
    assert!(dest.is_symlink());
}
