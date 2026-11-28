//! `tandemsec android` against a stand-in adb: this test executable copied as
//! `adb[.exe]`. Started under that name it plays a rooted emulator whose
//! state lives in files under `device/` next to the binary, and logs every
//! invocation to `device/log`. Hence `harness = false`.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::TempData;

const SERIAL: &str = "127.0.0.1:16416";
const CA_NAME: &str = "66659648.0";
const SYSTEM_CERT: &str = "original.0";

fn main() {
    let exe = std::env::current_exe().unwrap();
    if exe.file_stem().unwrap() == "adb" {
        fake_adb(&exe);
    }
    let tests: [(&str, fn()); 7] = [
        (
            "setup_installs_the_ca_and_sets_the_proxy",
            setup_installs_the_ca_and_sets_the_proxy,
        ),
        ("restore_undoes_the_setup", restore_undoes_the_setup),
        (
            "a_device_without_root_is_left_untouched",
            a_device_without_root_is_left_untouched,
        ),
        (
            "a_failed_install_leaves_the_proxy_unset",
            a_failed_install_leaves_the_proxy_unset,
        ),
        ("android_14_is_refused", android_14_is_refused),
        ("a_missing_adb_is_reported", a_missing_adb_is_reported),
        (
            "a_proxy_host_cannot_inject_shell_commands",
            a_proxy_host_cannot_inject_shell_commands,
        ),
    ];
    for (name, test) in tests {
        test();
        println!("test {name} ... ok");
    }
    println!("test result: ok. {} passed", tests.len());
}

/// The emulator side. Shell commands arrive as one string, as adb sends them.
fn fake_adb(exe: &Path) -> ! {
    let dev = exe.parent().unwrap().join("device");
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut log = fs::read_to_string(dev.join("log")).unwrap_or_default();
    log.push_str(&args.join(" | "));
    log.push('\n');
    fs::write(dev.join("log"), log).unwrap();

    if args.first().map(String::as_str) == Some("connect") {
        println!("connected to {}", args[1]);
        std::process::exit(0);
    }
    if args.first().map(String::as_str) == Some("-s") {
        assert_eq!(args[1], SERIAL, "unexpected device");
        args.drain(..2);
    }
    let rooted = dev.join("root").exists();
    let tmp = dev.join("tmp");
    match args[0].as_str() {
        "push" => {
            let remote = args[2]
                .strip_prefix("/data/local/tmp/")
                .expect("push target");
            fs::create_dir_all(&tmp).unwrap();
            fs::copy(&args[1], tmp.join(remote)).unwrap();
            println!("{}: 1 file pushed", args[1]);
        }
        "shell" => {
            let cmd = args[1..].join(" ");
            if cmd == "getprop ro.build.version.sdk" {
                println!("{}", fs::read_to_string(dev.join("sdk")).unwrap().trim());
            } else if cmd == "su -c id" {
                if !rooted {
                    eprintln!("/system/bin/sh: su: inaccessible or not found");
                    std::process::exit(127);
                }
                println!("uid=0(root) gid=0(root)");
            } else if let Some(value) = cmd.strip_prefix("settings put global http_proxy ") {
                fs::write(dev.join("proxy"), value).unwrap();
            } else if cmd == "settings delete global http_proxy" {
                let _ = fs::remove_file(dev.join("proxy"));
                println!("Deleted 1 rows");
            } else if let Some(script) = cmd.strip_prefix("su -c ") {
                assert!(rooted, "su without root");
                let script = script
                    .strip_prefix('\'')
                    .unwrap()
                    .strip_suffix('\'')
                    .unwrap();
                run_script(&dev, script);
            } else {
                panic!("unexpected shell command: {cmd}");
            }
        }
        other => panic!("unexpected adb command: {other}"),
    }
    std::process::exit(0);
}

/// Mirrors the effect of the two root scripts tandemsec sends.
fn run_script(dev: &Path, script: &str) {
    let certs = dev.join("certs");
    let mounted = dev.join("mounted");
    let pushed = dev.join("tmp").join(CA_NAME);
    let installed = certs.join(CA_NAME);
    if script.contains("mount -t tmpfs tmpfs /system/etc/security/cacerts") {
        assert!(
            script.contains(&format!("/data/local/tmp/{CA_NAME}")),
            "{script}"
        );
        if dev.join("readonly").exists() {
            eprintln!("mount: Permission denied");
            return;
        }
        fs::write(&mounted, "").unwrap();
        fs::copy(&pushed, &installed).unwrap();
        fs::remove_file(&pushed).unwrap();
        println!("tandemsec-ca-installed");
    } else if script.contains("umount /system/etc/security/cacerts") {
        if mounted.exists() && installed.exists() {
            fs::remove_file(&mounted).unwrap();
            fs::remove_file(&installed).unwrap();
        }
        println!("tandemsec-ca-removed");
    } else {
        panic!("unexpected script: {script}");
    }
}

/// A rooted Android 12 emulator with one system certificate.
fn device(data: &TempData, sdk: &str, rooted: bool) -> (String, PathBuf) {
    let bin = data.path().join("bin");
    let dev = bin.join("device");
    fs::create_dir_all(dev.join("certs")).unwrap();
    fs::write(dev.join("certs").join(SYSTEM_CERT), "").unwrap();
    fs::write(dev.join("sdk"), sdk).unwrap();
    if rooted {
        fs::write(dev.join("root"), "").unwrap();
    }
    let adb = bin
        .join("adb")
        .with_extension(std::env::consts::EXE_EXTENSION);
    fs::copy(std::env::current_exe().unwrap(), &adb).unwrap();
    (adb.display().to_string(), dev)
}

fn log(dev: &Path) -> Vec<String> {
    fs::read_to_string(dev.join("log"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn certs(dev: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dev.join("certs"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn setup_installs_the_ca_and_sets_the_proxy() {
    let data = TempData::new();
    let (adb, dev) = device(&data, "31", true);
    let out = data.ok(&["android", "setup", "--adb", &adb, "--device", SERIAL]);

    assert_eq!(certs(&dev), [CA_NAME, SYSTEM_CERT]);
    assert!(dev.join("mounted").exists());
    assert_eq!(
        fs::read_to_string(dev.join("proxy")).unwrap(),
        "10.0.2.2:8899"
    );
    let log = log(&dev);
    assert_eq!(log[0], format!("connect | {SERIAL}"));
    assert!(
        log[1..]
            .iter()
            .all(|l| l.starts_with(&format!("-s | {SERIAL} | "))),
        "{log:#?}"
    );
    assert!(out.contains(CA_NAME), "{out}");
    assert!(out.contains("10.0.2.2:8899"), "{out}");
    assert!(out.contains("tandemsec android restore"), "{out}");

    let other = TempData::new();
    let (adb, dev) = device(&other, "31", true);
    data.ok(&[
        "android",
        "setup",
        "--adb",
        &adb,
        "--device",
        SERIAL,
        "--host",
        "10.0.2.15",
        "--port",
        "9000",
    ]);
    assert_eq!(
        fs::read_to_string(dev.join("proxy")).unwrap(),
        "10.0.2.15:9000"
    );
}

fn restore_undoes_the_setup() {
    let data = TempData::new();
    let (adb, dev) = device(&data, "31", true);
    data.ok(&["android", "setup", "--adb", &adb, "--device", SERIAL]);
    let out = data.ok(&["android", "restore", "--adb", &adb, "--device", SERIAL]);

    assert_eq!(certs(&dev), [SYSTEM_CERT]);
    assert!(!dev.join("mounted").exists());
    assert!(!dev.join("proxy").exists());
    assert!(
        log(&dev)
            .iter()
            .any(|l| l.ends_with("settings delete global http_proxy"))
    );
    assert!(out.contains("restored"), "{out}");
}

fn a_device_without_root_is_left_untouched() {
    let data = TempData::new();
    let (adb, dev) = device(&data, "31", false);
    let err = data
        .run(&["android", "setup", "--adb", &adb, "--device", SERIAL])
        .unwrap_err();

    assert!(err.contains("root"), "{err}");
    assert_eq!(certs(&dev), [SYSTEM_CERT]);
    assert!(!dev.join("proxy").exists());
    assert!(
        !log(&dev).iter().any(|l| l.contains("push")),
        "{:#?}",
        log(&dev)
    );
}

fn a_failed_install_leaves_the_proxy_unset() {
    let data = TempData::new();
    let (adb, dev) = device(&data, "31", true);
    fs::write(dev.join("readonly"), "").unwrap();
    let err = data
        .run(&["android", "setup", "--adb", &adb, "--device", SERIAL])
        .unwrap_err();

    assert!(err.contains("could not install the CA"), "{err}");
    assert_eq!(certs(&dev), [SYSTEM_CERT]);
    assert!(!dev.join("proxy").exists());
}

fn android_14_is_refused() {
    let data = TempData::new();
    let (adb, dev) = device(&data, "34", true);
    let err = data
        .run(&["android", "setup", "--adb", &adb, "--device", SERIAL])
        .unwrap_err();

    assert!(err.contains("Android 14"), "{err}");
    assert_eq!(certs(&dev), [SYSTEM_CERT]);
    assert!(!dev.join("proxy").exists());
    assert!(
        !log(&dev).iter().any(|l| l.contains("su -c")),
        "{:#?}",
        log(&dev)
    );
}

fn a_missing_adb_is_reported() {
    let data = TempData::new();
    let missing = data.path().join("no-such-adb.exe");
    let err = data
        .run(&["android", "setup", "--adb", &missing.display().to_string()])
        .unwrap_err();
    assert!(err.contains("adb"), "{err}");
    assert!(err.contains("no-such-adb"), "{err}");
}

fn a_proxy_host_cannot_inject_shell_commands() {
    let data = TempData::new();
    let (adb, dev) = device(&data, "31", true);
    for host in ["10.0.2.2;reboot", "$(id)", "a b", ""] {
        let err = data
            .run(&[
                "android", "setup", "--adb", &adb, "--device", SERIAL, "--host", host,
            ])
            .unwrap_err();
        assert!(err.contains("host"), "{host}: {err}");
    }
    assert!(log(&dev).is_empty(), "{:#?}", log(&dev));
}
